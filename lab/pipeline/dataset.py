"""Membuat dataset.csv berlabel dari eve.json dan catatan serangan.

Label diberikan per flow, lalu jendela dianggap serangan bila memuat minimal satu flow serangan dalam
jendela pendek. Kolom sisa=1 menandai jendela normal yang jendela panjangnya masih memuat serangan lama.
Kolom ip, waktu, laju, sisa, dan n_flow_serangan hanya untuk analisis, bukan untuk melatih model.
"""
import csv
import json
import os
from collections import Counter
from pathlib import Path

from pipeline.fitur import JENDELA, NAMA_FITUR, Flow, Penghitung, baca_flow, detik

DATA = Path(os.environ.get("DATA", "/data"))
SERVER = os.environ.get("SERVER", "172.30.0.10")
LANGKAH = 5


def label_flow(f: Flow, serangan: list[dict]) -> dict | None:
    for s in serangan:
        if f.ip == s["ip"] and f.port_sumber in s["port_sumber"] and s["mulai"] <= f.mulai <= s["selesai"]:
            return s
    return None


def buat(flow: list[Flow], serangan: list[dict]) -> list[dict]:
    flow = sorted(flow, key=lambda f: f.tercatat)
    if not flow:
        return []
    hitung, i, baris = Penghitung(), 0, []
    waktu = flow[0].tercatat + LANGKAH
    while waktu <= flow[-1].tercatat + LANGKAH:
        while i < len(flow) and flow[i].tercatat <= waktu:
            hitung.tambah(flow[i])
            i += 1
        for ip, fitur, isi in hitung.ambil(waktu):
            semua = [(f, s) for f in isi if (s := label_flow(f, serangan))]
            kena = [s for f, s in semua if f.tercatat > waktu - JENDELA[0]]
            utama = Counter((s["jenis"], s["laju"]) for s in kena).most_common(1)
            jenis, laju = utama[0][0] if utama else ("normal", "")
            baris.append({"waktu": round(waktu, 3), "ip": ip, **fitur, "n_flow_serangan": len(kena),
                          "sisa": int(bool(semua) and not kena), "laju": laju, "label": jenis})
        waktu += LANGKAH
    return baris


def main():
    with open(DATA / "suricata" / "eve.json", encoding="utf-8") as f:
        flow = [x for x in (baca_flow(json.loads(b), SERVER) for b in f if b.endswith("\n")) if x]
    serangan = [json.loads(b) for c in sorted((DATA / "label").glob("*.jsonl")) for b in c.open(encoding="utf-8")]
    for s in serangan:
        s["mulai"], s["selesai"] = detik(s["mulai"]), detik(s["selesai"])
    baris = buat(flow, serangan)
    keluar = DATA / "olahan" / "dataset.csv"
    keluar.parent.mkdir(parents=True, exist_ok=True)
    with keluar.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, ["waktu", "ip", *NAMA_FITUR, "n_flow_serangan", "sisa", "laju", "label"])
        w.writeheader()
        w.writerows(baris)
    print(f"{len(flow)} flow -> {len(baris)} jendela")
    for (label, laju), n in sorted(Counter((b["label"], b["laju"]) for b in baris).items()):
        print(f"  {label} {laju}: {n}")


if __name__ == "__main__":
    main()
