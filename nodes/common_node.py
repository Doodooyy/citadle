import json
import math
import os
import time
import pandas as pd
import redis
from river import ensemble, forest, metrics, tree

NODE_NAME = os.getenv("NODE_NAME", "unknown-node")
NODE_ROLE = os.getenv("NODE_ROLE", "unknown-role")
REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))

DATA_FILES = [
    f.strip()
    for f in os.getenv(
        "DATA_FILES",
        "/app/data/Merged01.csv,/app/data/Merged02.csv,/app/data/Merged03.csv",
    ).split(",")
    if f.strip()
]
MAX_ROWS_PER_FILE = int(os.getenv("MAX_ROWS_PER_FILE", "20000"))  # 0 means all rows
QUEUE_MAX_LEN = int(os.getenv("QUEUE_MAX_LEN", "4000"))
MODEL_SUITE = os.getenv("MODEL_SUITE", "trees_and_forests").strip().lower()
RUN_TAG = os.getenv("RUN_TAG", "multi_csv_v1").strip()
RUN_DIR = os.path.join("/app/runs", RUN_TAG)

SLAVE1_LABELS = {"MITM-ARPSPOOFING", "DNS_SPOOFING", "DICTIONARYBRUTEFORCE"}
SLAVE2_WEB_LABELS = {
    "BROWSERHIJACKING",
    "BACKDOOR_MALWARE",
    "XSS",
    "UPLOADING_ATTACK",
    "SQLINJECTION",
    "COMMANDINJECTION",
}
SLAVE3_RECON_LABELS = {
    "VULNERABILITYSCAN",
    "RECON-HOSTDISCOVERY",
    "RECON-OSSCAN",
    "RECON-PORTSCAN",
    "RECON-PINGSWEEP",
}

ROLE_TO_QUEUE = {
    "spoofing-brute": "queue:slave1",
    "ddos-web-mirai": "queue:slave2",
    "dos-recon": "queue:slave3",
}


def connect_redis():
    while True:
        try:
            client = redis.Redis(
                host=REDIS_HOST,
                port=REDIS_PORT,
                decode_responses=True,
                socket_connect_timeout=10.0,
                socket_timeout=30.0,
            )
            if client.ping():
                print(f"[{NODE_NAME}] Connected to Redis at {REDIS_HOST}:{REDIS_PORT}", flush=True)
                return client
        except redis.RedisError as exc:
            print(f"[{NODE_NAME}] Waiting for Redis ({exc})...", flush=True)
            time.sleep(2)


def route_label(label: str):
    if label == "BENIGN":
        return None
    if label in SLAVE1_LABELS:
        return "queue:slave1"
    if label.startswith("DDOS-") or label.startswith("MIRAI-") or label in SLAVE2_WEB_LABELS:
        return "queue:slave2"
    if label.startswith("DOS-") or label in SLAVE3_RECON_LABELS:
        return "queue:slave3"
    return "queue:unmapped"


def push_with_backpressure(r: redis.Redis, queue_name: str, payload: str):
    while r.llen(queue_name) >= QUEUE_MAX_LEN:
        time.sleep(0.05)
    r.rpush(queue_name, payload)


def run_master(r: redis.Redis):
    time.sleep(4)
    counts = {
        "benign": 0,
        "queue:slave1": 0,
        "queue:slave2": 0,
        "queue:slave3": 0,
        "queue:unmapped": 0,
    }
    total_rows = 0
    start_time = time.perf_counter()

    for csv_path in DATA_FILES:
        if not os.path.exists(csv_path):
            print(f"[{NODE_NAME}] Skipping missing file: {csv_path}", flush=True)
            continue

        file_rows = 0
        print(f"[{NODE_NAME}] Streaming {csv_path} (max_rows={MAX_ROWS_PER_FILE or 'ALL'})...", flush=True)

        for chunk in pd.read_csv(csv_path, chunksize=2000, low_memory=False):
            label_col = "label" if "label" in chunk.columns else chunk.columns[-1]
            feature_cols = [c for c in chunk.columns if c != label_col]
            chunk[feature_cols] = chunk[feature_cols].astype("float32")

            for row in chunk.itertuples(index=False):
                if MAX_ROWS_PER_FILE > 0 and file_rows >= MAX_ROWS_PER_FILE:
                    break
                file_rows += 1
                total_rows += 1

                row_dict = row._asdict()
                raw_label = str(row_dict.pop(label_col)).strip().upper()
                target_queue = route_label(raw_label)

                if target_queue is None:
                    counts["benign"] += 1
                    continue

                clean_features = {
                    k: float(v)
                    for k, v in row_dict.items()
                    if isinstance(v, (int, float)) and math.isfinite(float(v))
                }
                payload = json.dumps({
                    "source_file": os.path.basename(csv_path),
                    "sample_id": total_rows,
                    "true_label": raw_label,
                    "features": clean_features,
                })
                push_with_backpressure(r, target_queue, payload)
                counts[target_queue] = counts.get(target_queue, 0) + 1

            if MAX_ROWS_PER_FILE > 0 and file_rows >= MAX_ROWS_PER_FILE:
                break

        print(f"[{NODE_NAME}] Finished {os.path.basename(csv_path)}: {file_rows} rows", flush=True)

    elapsed = time.perf_counter() - start_time
    print(f"[{NODE_NAME}] Routed {total_rows} total rows in {elapsed:.2f}s | {counts}", flush=True)
    while True:
        time.sleep(30)


def build_models(suite: str) -> dict:
    catalog = {
        "HT": lambda: tree.HoeffdingTreeClassifier(),
        "EFDT": lambda: tree.ExtremelyFastDecisionTreeClassifier(),
        "AMF": lambda: forest.AMFClassifier(n_estimators=5, seed=42),
        "ARF": lambda: forest.ARFClassifier(n_models=5, seed=42),
        "SRP": lambda: ensemble.SRPClassifier(n_models=5, seed=42),
        "lbARF": lambda: ensemble.LeveragingBaggingClassifier(
            model=forest.ARFClassifier(n_models=3, seed=42), n_models=3, seed=42
        ),
        "lbAMF": lambda: ensemble.LeveragingBaggingClassifier(
            model=forest.AMFClassifier(n_estimators=3, seed=42), n_models=3, seed=42
        ),
    }

    suites = {
        "baseline": ["ARF", "SRP"],
        "trees_and_forests": ["HT", "EFDT", "AMF", "ARF"],
        "bagging": ["lbARF", "lbAMF"],
        "all": ["HT", "EFDT", "AMF", "ARF", "SRP", "lbARF", "lbAMF"],
    }
    selected = suites.get(suite, suites["trees_and_forests"])
    return {name: catalog[name]() for name in selected}


def save_metrics(processed: int, label_tally: dict, trackers: dict):
    os.makedirs(RUN_DIR, exist_ok=True)
    report = {
        "node_name": NODE_NAME,
        "node_role": NODE_ROLE,
        "run_tag": RUN_TAG,
        "model_suite": MODEL_SUITE,
        "samples_processed": processed,
        "class_distribution": label_tally,
        "models": {},
    }

    for model_name, state in trackers.items():
        avg_infer_us = (state["infer_sec"] / processed) * 1e6 if processed else 0.0
        avg_learn_us = (state["learn_sec"] / processed) * 1e6 if processed else 0.0
        report["models"][model_name] = {
            "accuracy": round(state["acc"].get(), 4),
            "macro_f1": round(state["f1"].get(), 4),
            "avg_inference_latency_us": round(avg_infer_us, 2),
            "avg_learning_latency_us": round(avg_learn_us, 2),
        }

    out_path = os.path.join(RUN_DIR, f"{NODE_NAME}_{RUN_TAG}.json")
    with open(out_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"[{NODE_NAME}] Saved report -> {out_path}", flush=True)


def run_slave(r: redis.Redis):
    queue_name = ROLE_TO_QUEUE.get(NODE_ROLE)
    if not queue_name:
        print(f"[{NODE_NAME}] Unknown role '{NODE_ROLE}', idling.", flush=True)
        while True:
            time.sleep(30)

    models = build_models(MODEL_SUITE)
    trackers = {
        name: {
            "model": mdl,
            "acc": metrics.Accuracy(),
            "f1": metrics.MacroF1(),
            "infer_sec": 0.0,
            "learn_sec": 0.0,
        }
        for name, mdl in models.items()
    }

    print(
        f"[{NODE_NAME}] ({NODE_ROLE}) suite={MODEL_SUITE} models={list(trackers.keys())} "
        f"listening on {queue_name}...",
        flush=True,
    )
    processed = 0
    label_tally = {}
    report_saved = False

    while True:
        item = r.blpop(queue_name, timeout=6)
        if item is None:
            if processed > 0 and not report_saved:
                save_metrics(processed, label_tally, trackers)
                for name, st in trackers.items():
                    avg_us = (st["infer_sec"] / processed) * 1e6
                    print(
                        f"[{NODE_NAME}] {name} FINAL | n={processed} | "
                        f"Acc={st['acc'].get():.4f} | MacroF1={st['f1'].get():.4f} | "
                        f"Infer={avg_us:.1f} us/sample",
                        flush=True,
                    )
                report_saved = True
            continue

        report_saved = False
        _, raw_msg = item
        msg = json.loads(raw_msg)
        y_true = msg["true_label"]
        x = {k: float(v) for k, v in msg["features"].items()}

        processed += 1
        label_tally[y_true] = label_tally.get(y_true, 0) + 1

        for name, st in trackers.items():
            t0 = time.perf_counter()
            y_pred = st["model"].predict_one(x)
            t1 = time.perf_counter()

            if y_pred is not None:
                st["acc"].update(y_true, y_pred)
                st["f1"].update(y_true, y_pred)

            st["model"].learn_one(x, y_true)
            t2 = time.perf_counter()

            st["infer_sec"] += (t1 - t0)
            st["learn_sec"] += (t2 - t1)

        if processed % 1000 == 0:
            summary = " | ".join(
                f"{n}={st['acc'].get():.4f}" for n, st in trackers.items()
            )
            print(f"[{NODE_NAME}] n={processed} | {summary}", flush=True)


if __name__ == "__main__":
    redis_client = connect_redis()
    if NODE_ROLE == "master-triage":
        run_master(redis_client)
    else:
        run_slave(redis_client)
