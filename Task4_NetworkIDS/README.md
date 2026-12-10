# Network Intrusion Detection System (Suricata)
CodeAlpha Cyber Security Internship, Task 4

## Features
- Detects ICMP ping, SYN port scan, SSH brute force, /etc/passwd access, SQL injection
- Blocks the attacker IP automatically (response.py)
- Visualizes alerts (dashboard.py)

## Lab
Ubuntu (Suricata 8.0.8) and Kali Linux (attacker) on VMware

## Run
1. Set HOME_NET and the interface in suricata.yaml
2. Copy local.rules to /etc/suricata/rules/
3. sudo systemctl restart suricata
4. sudo python3 response.py
5. sudo python3 dashboard.py

## Screenshots
See the screenshots folder.
