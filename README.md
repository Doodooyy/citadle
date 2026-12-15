## CITADLE
This is a demostration for CITADLE - Cyber Intrusion Tracking And Defense Layered Environment - An IDS built to identify attacks on IoT networks (such as mirai botnet, DDoS, Recon, etc.). 

This setup uses 4 Docker containers to emulate 1 master raspberry pi and 3 slave raspberry pis, we use redis list queues for inter-node messaging. 
Using the CiCIoT 2023 dataset, We apply Online ML ensemble algorithms (such as ARPClassifier and SRFClassifier) to classify incoming packets in real-time.

This readme is a WiP!
