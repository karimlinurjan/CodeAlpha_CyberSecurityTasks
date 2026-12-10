import json
from collections import Counter

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

signatures, sources, timeline = Counter(), Counter(), Counter()

with open("/var/log/suricata/eve.json") as f:
    for line in f:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if e.get("event_type") == "alert":
            signatures[e["alert"]["signature"]] += 1
            sources[e["src_ip"]] += 1
            timeline[e["timestamp"][11:16]] += 1

fig, axes = plt.subplots(3, 1, figsize=(11, 12))
top = signatures.most_common(10)
axes[0].barh([n for n, _ in top], [c for _, c in top])
axes[0].set_title("Top alerts")
axes[1].bar(list(sources), list(sources.values()))
axes[1].set_title("Alerts by source IP")
times = sorted(timeline)
axes[2].plot(times, [timeline[t] for t in times], marker="o")
axes[2].set_title("Alerts over time")
axes[2].tick_params(axis="x", rotation=90)
plt.tight_layout()
plt.savefig("dashboard.png")
print("Saved dashboard.png")
