"""Menilai fitur dengan model ONNX dan menjelaskan alasannya dengan SHAP."""
import json
from pathlib import Path

import joblib
import numpy as np
import onnxruntime as ort
import shap

from pipeline.fitur import NAMA_FITUR

# Ukuran, jumlah paket, dan durasi tidak dipakai: di lab, nilainya menjadi sidik jari skrip simulasi.
FITUR_MODEL = [f for f in NAMA_FITUR if not f.startswith(("rerata_byte", "rerata_paket", "rerata_durasi"))]
MODEL = Path(__file__).parent / "model"
MITRE = {"port_scan": "T1046", "brute_web": "T1110", "brute_ssh": "T1110"}
ARTI = {"n_koneksi": "jumlah koneksi", "n_port": "jumlah port berbeda", "rasio_port_unik": "rasio port berbeda",
        "rasio_tanpa_data": "koneksi tanpa isi", "rasio_reset": "koneksi ditolak", 
        "rerata_jeda": "rata-rata jeda",
        "variasi_jeda": "variasi jeda", "rasio_ssh": "porsi koneksi SSH", "rasio_web": "porsi koneksi web"}


# Ditetapkan di kerangka kerja sebelum model dilatih
AMBANG = {"sedang": 0.5, "tinggi": 0.9}


def tingkat(skor: float) -> str:
    return "tinggi" if skor >= AMBANG["tinggi"] else "sedang" if skor >= AMBANG["sedang"] else "rendah"


def arti(fitur: str) -> str:
    dasar, jendela = fitur.rsplit("_", 1)
    return f"{ARTI[dasar]} ({'1 menit' if jendela == '60s' else '10 menit'})"


class Penilai:
    def __init__(self):
        self.info = json.loads((MODEL / "info.json").read_text(encoding="utf-8"))
        if self.info["fitur"] != FITUR_MODEL:
            raise RuntimeError("Fitur model tidak sama dengan fitur pipeline. Latih ulang modelnya.")
        self.kelas = self.info["kelas"]
        self.normal = self.kelas.index("normal")
        opsi = ort.SessionOptions()
        opsi.intra_op_num_threads = 1
        self.sesi = ort.InferenceSession(MODEL / "model.onnx", opsi, providers=["CPUExecutionProvider"])
        self.penjelas = shap.TreeExplainer(joblib.load(MODEL / "model.joblib"))

    def peluang(self, x: np.ndarray) -> np.ndarray:
        return self.sesi.run(None, {"x": x.astype(np.float32)})[1]

    def nilai(self, fitur: list[dict], jumlah_alasan: int = 3) -> list[dict]:
        x = np.array([[f[n] for n in FITUR_MODEL] for f in fitur], dtype=np.float32)
        peluang = self.peluang(x)
        # pengaruh ke skor ancaman adalah kebalikan pengaruh ke kelas normal
        pengaruh = -np.asarray(self.penjelas.shap_values(x, check_additivity=False))[:, :, self.normal]
        hasil = []
        for baris, p, s in zip(x, peluang, pengaruh):
            serangan = np.where(np.arange(len(p)) == self.normal, -1, p)
            jenis = self.kelas[int(serangan.argmax())]
            urut = np.argsort(-np.abs(s))[:jumlah_alasan]
            skor = round(float(1 - p[self.normal]), 4)
            hasil.append({"skor": skor, "tingkat": tingkat(skor), "jenis": jenis, "mitre": MITRE[jenis],
                          "alasan": [{"fitur": FITUR_MODEL[i], "arti": arti(FITUR_MODEL[i]), "nilai": round(float(baris[i]), 4),
                                      "pengaruh": round(float(s[i]), 4)} for i in urut]})
        return hasil
