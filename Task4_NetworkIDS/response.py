import ipaddress
import json
import subprocess
import time
from datetime import datetime

EVE = "/var/log/suricata/eve.json"
BLOCK_SIDS = {1000002, 1000003, 1000004, 1000005}
WHITELIST = {"127.0.0.1", "10.0.0.138", "10.0.0.2", "10.0.0.1"}
blocked = set()

def block(ip, reason):
    ipaddress.ip_address(ip)
    subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"], check=True)
    blocked.add(ip)
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} BLOCKED {ip} reason: {reason}"
    print(line, flush=True)
    with open("blocked.log", "a") as log:
        log.write(line + "\n")

def follow(path):
    with open(path) as f:
        f.seek(0, 2)
        buffer = ""
        while True:
            buffer += f.readline()
            if buffer.endswith("\n"):
                yield buffer
                buffer = ""
            else:
                time.sleep(0.5)

print("Response system is running...", flush=True)
for raw in follow(EVE):
    event = json.loads(raw)
    if event.get("event_type") != "alert":
        continue
    ip = event.get("src_ip")
    alert = event["alert"]
    if alert["signature_id"] in BLOCK_SIDS and ip not in WHITELIST | blocked:
        block(ip, alert["signature"])
