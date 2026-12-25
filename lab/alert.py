"""Menampilkan alert Suricata. Contoh: python alert.py 60 (60 detik terakhir) atau python alert.py semua [folder data]"""
import json
import sys
import time
from datetime import datetime
from pathlib import Path

rentang = sys.argv[1] if len(sys.argv) > 1 else "60"
data = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).parent / "data"
if rentang != "semua":
    time.sleep(2)  # beri waktu Suricata menulis
sejak = 0 if rentang == "semua" else time.time() - float(rentang)
ada = 0
for baris in (data / "suricata/eve.json").open(encoding="utf-8"):
    if '"event_type":"alert"' not in baris or not baris.endswith("\n"):
        continue
    e = json.loads(baris)
    waktu = datetime.fromisoformat(e["timestamp"])
    if waktu.timestamp() >= sejak:
        ada += 1
        print(f"ALERT {waktu.astimezone():%H:%M:%S}  {e['src_ip']}  {e['alert']['signature']}")
print(f"{ada} alert")