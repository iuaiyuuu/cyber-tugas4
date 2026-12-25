"""Menampilkan skor AI terbaru tiap IP. Belum ada yang diblokir. Contoh: python skor.py 30 (30 detik terakhir)"""
import json
import sys
import time
from datetime import datetime
from pathlib import Path

sejak = time.time() - float(sys.argv[1] if len(sys.argv) > 1 else 30)
puncak = {}
for baris in (Path(__file__).parent / "data/olahan/skor.jsonl").open(encoding="utf-8"):
    b = json.loads(baris)
    t = datetime.fromisoformat(b["waktu"])
    if t.timestamp() >= sejak and b["skor"] >= puncak.get(b["ip"], {"skor": -1})["skor"]:
        puncak[b["ip"]] = {**b, "jam": f"{t.astimezone():%H:%M:%S}"}
for ip, b in sorted(puncak.items(), key=lambda x: -x[1]["skor"]):
    tindakan = "saran: blokir" if b["skor"] >= 0.9 else "saran: analis" if b["skor"] >= 0.5 else "catat"
    dugaan = f"{b['jenis']} ({b['mitre']})" if b["skor"] >= 0.5 else "-"
    print(f"{b['jam']}  {ip:<12} skor {b['skor']:.2f}  {tindakan:<17}{dugaan}")
    if b["skor"] >= 0.5:
        for a in b["alasan"]:
            print(f"            {a['pengaruh']:+.2f}  {a['arti']} = {a['nilai']:g}")
