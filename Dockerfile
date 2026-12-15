FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir numpy pandas river redis
COPY nodes/ /app/nodes
CMD ["python3", "/app/nodes/common_node.py"]
