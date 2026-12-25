"""Menampilkan keputusan terakhir dari catatan audit: python -m llm.riwayat [jumlah]"""
import json
import sys
from pathlib import Path

n = int(sys.argv[1]) if len(sys.argv) > 1 else 5
for b in (Path(__file__).parent.parent / "data/respons/audit.jsonl").open(encoding="utf-8").readlines()[-n:]:
    b = json.loads(b)
    print(f"{b['waktu'][11:19]}  {b['ip']}  {b['tindakan']}  oleh {b['oleh']}" + (f"  skor {b['skor']}" if b.get("skor") else ""))
    if b["oleh"] == "granite":
        f = b["fakta"]
        print(f"          jawaban model {b['jawaban_model']} ({b['detik_model']} detik), login gagal {f['failed_logins']} dari {f['logins']}")
        print(f"          alasan: {b['alasan']}")
        if b["diubah_pagar"]:
            print(f"          diubah pagar: {b['diubah_pagar']}")
