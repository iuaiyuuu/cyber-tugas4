"""Menunggu sampai serangan dari satu IP bisa ditindak lagi. Dijalankan di kontainer respons oleh file bat."""
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

DATA = Path("/data/respons")
JEDA = {"blokir_berakhir": 60, "blokir_dilepas": 300, "ditolak": 300, "ditutup": 300}  # sama dengan kebijakan.json


def mulai_layanan() -> float:
    """Jeda hanya disimpan di memori layanan, jadi hilang saat layanan dimulai ulang."""
    detak = int(Path("/proc/1/stat").read_text().rsplit(")", 1)[1].split()[19]) / os.sysconf("SC_CLK_TCK")
    boot = next(int(b.split()[1]) for b in Path("/proc/stat").read_text().splitlines() if b.startswith("btime"))
    return boot + detak


def bebas(ip: str) -> float:
    blokir = json.loads((DATA / "blokir.json").read_text() or "{}")
    batas = blokir[ip] + 60 if ip in blokir else 0
    awal = mulai_layanan()
    for b in (DATA / "audit.jsonl").read_text(encoding="utf-8").splitlines():
        b = json.loads(b)
        t = datetime.fromisoformat(b["waktu"]).timestamp()
        if b["ip"] == ip and t >= awal and b["tindakan"] in JEDA:
            batas = max(batas, t + JEDA[b["tindakan"]])
    return batas


ip = sys.argv[1]
sisa = bebas(ip) - time.time()
if sisa > 0:
    print(f"IP {ip} baru saja ditangani sistem, jadi serangan baru belum akan ditindak.", flush=True)
    print("Menunggu dulu, serangan dimulai sendiri. Jangan tutup jendela ini.", flush=True)
    if len(sys.argv) > 2:
        sys.exit(print(f"sisa {sisa:.0f} detik"))
    while (sisa := bebas(ip) + 2 - time.time()) > 0:
        print(f"  {sisa:.0f} detik lagi...", flush=True)
        time.sleep(min(10, sisa))
