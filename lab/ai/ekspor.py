"""Mengekspor jendela yang skornya sedang atau tinggi, untuk diputar ulang oleh lapisan keputusan LLM.

Skor data latih diambil dari validasi silang per IP, karena model terlalu yakin pada data yang pernah dilihatnya.
"""
import json

import numpy as np
from sklearn.base import clone
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict

import joblib

from ai.latih import HASIL, muat
from ai.penilai import FITUR_MODEL, MODEL, tingkat
from pipeline.fitur import NAMA_FITUR

pakai = [NAMA_FITUR.index(f) for f in FITUR_MODEL]
model = joblib.load(MODEL / "model.joblib")
kelas = list(model.classes_)
normal = kelas.index("normal")
for nama in ("latih", "uji"):
    sesi, baris, x, y, ip = muat(nama)
    x = x[:, pakai]
    p = (cross_val_predict(clone(model), x, y, groups=ip, cv=StratifiedGroupKFold(4, shuffle=True, random_state=0), method="predict_proba")
         if nama == "latih" else model.predict_proba(x))
    keluar = []
    for b, q, f in zip(baris, p, x):
        skor = round(float(1 - q[normal]), 4)
        if tingkat(skor) != "rendah":
            q[normal] = -1
            keluar.append({"ip": b["ip"], "t": float(b["waktu"]), "skor": skor, "tingkat": tingkat(skor), "jenis": kelas[int(np.argmax(q))],
                           "fitur": {n: round(float(v), 4) for n, v in zip(FITUR_MODEL, f)}})
    (HASIL / f"jendela-{nama}.json").write_text(json.dumps(keluar), encoding="utf-8")
    print(nama, len(keluar), "jendela,", len({k["ip"] for k in keluar}), "sesi,", sum(k["tingkat"] == "sedang" for k in keluar), "sedang")
