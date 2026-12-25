"""Melatih model dari data/latih, lalu menilainya satu kali pada data/uji.

Model utama Random Forest, dipilih sebelum melihat data uji. Dua model lain hanya pembanding.
"""
import csv
import json
import time
from collections import defaultdict
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from ai.penilai import AMBANG as TINGKAT, FITUR_MODEL, MODEL, Penilai
from pipeline.fitur import NAMA_FITUR, detik

DATA, HASIL = Path("/data"), Path("/app/hasil")
AMBANG = tuple(TINGKAT.values())


def muat(nama):
    sesi = json.loads((DATA / nama / "sesi.json").read_text(encoding="utf-8"))
    baris = [b for b in csv.DictReader((DATA / nama / "olahan" / "dataset.csv").open(encoding="utf-8"))
             if b["ip"] in sesi and b["sisa"] == "0"]
    x = np.array([[float(b[f]) for f in NAMA_FITUR] for b in baris], dtype=np.float32)
    return sesi, baris, x, np.array([b["label"] for b in baris]), np.array([b["ip"] for b in baris])


def skor(model, x):
    return 1 - model.predict_proba(x)[:, list(model.classes_).index("normal")]


def ukur(benar, s):
    """benar: True untuk serangan. Persentase alarm salah dihitung dari jendela normal."""
    h = {"roc_auc": roc_auc_score(benar, s), "pr_auc": average_precision_score(benar, s)}
    for a in AMBANG:
        d = s >= a
        h[f"ambang_{a}"] = {"presisi": precision_score(benar, d, zero_division=0), "recall": recall_score(benar, d),
                            "f1": f1_score(benar, d), "alarm_salah": float(d[~benar].mean())}
    return h


def alert_suricata(nama):
    per_ip = defaultdict(list)
    for b in (DATA / nama / "suricata" / "eve.json").open(encoding="utf-8"):
        if '"event_type":"alert"' in b:
            e = json.loads(b)
            per_ip[e["src_ip"]].append(detik(e["timestamp"]))
    return per_ip


def main():
    HASIL.mkdir(exist_ok=True)
    MODEL.mkdir(exist_ok=True)
    sesi_latih, _, x, y, ip = muat("latih")
    sesi_uji, uji, xu, yu, ipu = muat("uji")
    assert not set(ip) & set(ipu), "IP latih dan uji tidak boleh sama"
    semua, semua_uji = x, xu
    pakai = [NAMA_FITUR.index(f) for f in FITUR_MODEL]
    x, xu = x[:, pakai], xu[:, pakai]
    peran_latih = np.array([sesi_latih[i]["peran"] for i in ip])
    peran = np.array([sesi_uji[i]["peran"] for i in ipu])
    calon = {
        "regresi_logistik": make_pipeline(StandardScaler(), LogisticRegression(max_iter=5000, class_weight="balanced")),
        "pohon_keputusan": DecisionTreeClassifier(min_samples_leaf=5, class_weight="balanced", random_state=0),
        "random_forest": RandomForestClassifier(200, min_samples_leaf=3, max_depth=12, class_weight="balanced_subsample",
                                                random_state=0, n_jobs=-1)}
    h = {"dilatih": datetime.now(timezone.utc).isoformat(timespec="seconds"),
         "jumlah": {n: {str(k): int((lab == k).sum()) for k in sorted(set(lab))} for n, lab in (("latih", y), ("uji", yu))}}
    lipat = StratifiedGroupKFold(4, shuffle=True, random_state=0)
    kelas = sorted(set(y))
    h["validasi_silang"], h["uji"] = {}, {}
    for nama, m in calon.items():
        p = cross_val_predict(m, x, y, groups=ip, cv=lipat, method="predict_proba")
        h["validasi_silang"][nama] = ukur(y != "normal", 1 - p[:, kelas.index("normal")])
        m.fit(x, y)
        h["uji"][nama] = ukur(yu != "normal", skor(m, xu))

    # Pemeriksaan kejujuran: berapa banyak skor bergantung pada fitur sidik jari dan pada peran yang sudah dikenal
    m = clone(calon["random_forest"]).fit(semua, y)
    h["dengan_semua_fitur"] = ukur(yu != "normal", skor(m, semua_uji))
    h["peran_disembunyikan"] = {}
    for p in sorted(set(peran_latih[y == "normal"]) - {"wifi_disusupi"}):
        m = clone(calon["random_forest"]).fit(x[peran_latih != p], y[peran_latih != p])
        q = skor(m, xu[peran == p])
        h["peran_disembunyikan"][p] = {str(a): float((q >= a).mean()) for a in AMBANG}

    model = calon["random_forest"]
    model.set_params(n_jobs=1)
    onx = convert_sklearn(model, initial_types=[("x", FloatTensorType([None, len(FITUR_MODEL)]))],
                          options={id(model): {"zipmap": False}}, target_opset={"": 17, "ai.onnx.ml": 3})
    (MODEL / "model.onnx").write_bytes(onx.SerializeToString())
    joblib.dump(model, MODEL / "model.joblib")
    (MODEL / "info.json").write_text(json.dumps({"dilatih": h["dilatih"], "fitur": FITUR_MODEL, "kelas": list(model.classes_)}, indent=1))
    penilai = Penilai()
    po = penilai.peluang(xu)
    h["beda_onnx_maks"] = float(np.abs(po - model.predict_proba(xu)).max())
    assert h["beda_onnx_maks"] < 1e-4
    s = 1 - po[:, penilai.normal]

    # rincian per kelompok
    laju = np.array([b["laju"] for b in uji])
    h["alarm_salah_per_peran"] = {p: {str(a): float((s[(peran == p) & (yu == "normal")] >= a).mean()) for a in AMBANG}
                                  for p in sorted(set(peran[yu == "normal"]))}
    h["recall_per_serangan"] = {}
    for j in sorted(set(yu) - {"normal"}):
        for nama, saring in (("cepat", (laju == "cepat")), ("lambat", (laju == "lambat") & (peran == "penyerang")),
                             ("lebih_lambat", peran == "penyerang_ekstra"), ("dari_wifi", peran == "wifi_disusupi")):
            pilih = (yu == j) & saring & ((peran != "wifi_disusupi") | (nama == "dari_wifi"))
            if pilih.any():
                h["recall_per_serangan"][f"{j} {nama}"] = {"n": int(pilih.sum()), **{str(a): float((s[pilih] >= a).mean()) for a in AMBANG}}

    # per sesi: apakah pernah terdeteksi, dan berapa lama sejak serangan pertama
    alert = alert_suricata("uji")
    t = np.array([float(b["waktu"]) for b in uji])
    per_sesi = []
    for i, info in sesi_uji.items():
        m = ipu == i
        mulai = min((detik(json.loads(b)["mulai"]) for b in (DATA / "uji/label" / f"serangan-{i}.jsonl").open()), default=None) if info["serangan"] else None
        kena = {str(a): t[m & (s >= a) & (t >= (mulai or 0))] for a in AMBANG}
        al = [w for w in alert[i] if w >= (mulai or 0)]
        jenis = sorted(set(yu[m]) - {"normal"})
        per_sesi.append({"ip": i, "peran": info["peran"], "jenis": jenis[0] if jenis else "normal",
                         "laju": next(iter(sorted(set(laju[m]) - {""})), ""), "suricata": bool(al),
                         **{f"ai_{a}": bool(len(k)) for a, k in kena.items()},
                         **{f"detik_{a}": round(float(k.min() - mulai), 1) if mulai and len(k) else None for a, k in kena.items()}})
    h["per_sesi"] = per_sesi
    h["ringkas_sesi"] = {}
    for nama, saring in (("serangan cepat", lambda r: r["laju"] == "cepat"), ("serangan lambat", lambda r: r["laju"] == "lambat"),
                         ("normal", lambda r: r["jenis"] == "normal")):
        r = [q for q in per_sesi if saring(q)]
        h["ringkas_sesi"][nama] = {"jumlah": len(r), **{k: sum(q[k] for q in r) for k in ("suricata", "ai_0.5", "ai_0.9")}}

    # fitur terpenting dan kecepatan
    contoh = xu[np.random.default_rng(0).choice(len(xu), min(300, len(xu)), replace=False)]
    sv = np.asarray(penilai.penjelas.shap_values(contoh, check_additivity=False))[:, :, penilai.normal]
    urut = np.argsort(-np.abs(sv).mean(0))[:8]
    h["fitur_terpenting"] = {FITUR_MODEL[i]: float(np.abs(sv).mean(0)[i]) for i in urut}
    waktu = {"onnx": [], "onnx_dan_shap": []}
    for b in contoh:
        a = time.perf_counter(); penilai.peluang(b[None]); waktu["onnx"].append(time.perf_counter() - a)
        a = time.perf_counter(); penilai.nilai([dict(zip(FITUR_MODEL, b))]); waktu["onnx_dan_shap"].append(time.perf_counter() - a)
    h["latensi_ms"] = {k: {"p50": float(np.percentile(v, 50) * 1e3), "p95": float(np.percentile(v, 95) * 1e3)} for k, v in waktu.items()}
    (HASIL / "metrik.json").write_text(json.dumps(h, indent=1), encoding="utf-8")
    with (HASIL / "metrik.txt").open("w", encoding="utf-8") as f, redirect_stdout(f):
        cetak(h)
    cetak(h)


def cetak(h):
    print("Jumlah jendela:", h["jumlah"])
    for bagian in ("validasi_silang", "uji"):
        print(f"\n{bagian:<17}{'PR-AUC':>8}" + "".join(f"{f'recall@{a}':>12}{f'salah@{a}':>11}" for a in AMBANG))
        for n, m in h[bagian].items():
            print(f"{n:<17}{m['pr_auc']:>8.3f}" + "".join(f"{m[f'ambang_{a}']['recall']:>12.1%}{m[f'ambang_{a}']['alarm_salah']:>11.1%}" for a in AMBANG))
    print("\nRecall Random Forest per serangan (ambang 0.5 | 0.9)")
    for n, v in h["recall_per_serangan"].items():
        print(f"  {n:<24}{v['0.5']:>7.1%}{v['0.9']:>8.1%}  (n={v['n']})")
    print("Alarm salah per peran (ambang 0.5 | 0.9)")
    for n, v in h["alarm_salah_per_peran"].items():
        print(f"  {n:<24}{v['0.5']:>7.1%}{v['0.9']:>8.1%}")
    print("Alarm salah bila peran itu tidak ada saat latih (ambang 0.5 | 0.9)")
    for n, v in h["peran_disembunyikan"].items():
        print(f"  {n:<24}{v['0.5']:>7.1%}{v['0.9']:>8.1%}")
    m = h["dengan_semua_fitur"]
    print(f"Dengan semua fitur (0.5): recall {m['ambang_0.5']['recall']:.1%}, alarm salah {m['ambang_0.5']['alarm_salah']:.1%}")
    print("Sesi yang pernah ditandai:")
    for n, v in h["ringkas_sesi"].items():
        print(f"  {n:<16} dari {v['jumlah']:>2}: Suricata {v['suricata']}, AI>=0.5 {v['ai_0.5']}, AI>=0.9 {v['ai_0.9']}")
    print("Fitur terpenting:", ", ".join(h["fitur_terpenting"]))
    print("Latensi ms:", {k: {q: round(w, 2) for q, w in v.items()} for k, v in h["latensi_ms"].items()})


if __name__ == "__main__":
    main()
