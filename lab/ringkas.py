"""Ringkasan hasil uji: alert Suricata per serangan, dan isi dataset. Contoh: python ringkas.py [folder data]"""
import csv
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

DATA = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "data"
detik = lambda t: datetime.fromisoformat(t).timestamp()

eve = [json.loads(b) for b in (DATA / "suricata/eve.json").open(encoding="utf-8") if b.endswith("\n")]
alert = [(detik(e["timestamp"]), e["src_ip"], e["alert"]["signature"]) for e in eve if e["event_type"] == "alert"]
serangan = [json.loads(b) for c in sorted((DATA / "label").glob("*.jsonl")) for b in c.open(encoding="utf-8")]
serangan.sort(key=lambda s: s["mulai"])
flow = defaultdict(set)
for e in eve:
    if e["event_type"] == "flow" and e["proto"] == "TCP":
        flow[e["src_ip"], e.get("src_port")].add((detik(e["flow"]["start"]), e["dest_port"]))

print(f"{'serangan':<11}{'laju':<8}{'dari':<13}{'dikirim':>8}{'terekam':>9}{'alert':>7}")
terpakai = set()
for s in serangan:
    a, b = detik(s["mulai"]), detik(s["selesai"])
    rekam = sum(a <= t <= b for p in s["port_sumber"] for t, _ in flow[s["ip"], p])
    kena = {i for i, (t, ip, _) in enumerate(alert) if ip == s["ip"] and a <= t <= b + 1}
    terpakai |= kena
    print(f"{s['jenis']:<11}{s['laju']:<8}{s['ip']:<13}{s['jumlah']:>8}{rekam:>9}{len(kena):>7}")
print("\nAlert di luar waktu serangan:", dict(Counter((ip, n) for i, (_, ip, n) in enumerate(alert) if i not in terpakai)) or "tidak ada")

baris = list(csv.DictReader((DATA / "olahan/dataset.csv").open(encoding="utf-8")))
print(f"\ndataset.csv: {len(baris)} baris")
for (label, laju), n in sorted(Counter((b["label"], b["laju"]) for b in baris).items()):
    print(f"  {label:<11}{laju:<8}{n:>5}")
