"""Analisis SHAP pada data uji: fitur terpenting, penjelasan satu alert, salah alarm, dan uji apakah alasannya benar-benar memengaruhi skor."""
import json

import numpy as np

from ai.latih import DATA, HASIL, muat
from ai.penilai import FITUR_MODEL, Penilai, arti
from pipeline.fitur import NAMA_FITUR

CONTOH = ("172.30.0.66", "2026-12-24T21:51:10")  # alert yang ditelusuri di paper


def main():
    p = Penilai()
    pakai = [NAMA_FITUR.index(f) for f in FITUR_MODEL]
    _, _, xl, yl, _ = muat("latih")
    sesi, _, x, y, ip = muat("uji")
    x, xl = x[:, pakai], xl[:, pakai]
    peran = np.array([sesi[i]["peran"] for i in ip])
    sv = lambda a: -np.asarray(p.penjelas.shap_values(a, check_additivity=False))[:, :, p.normal]
    skor = lambda a: 1 - p.peluang(a)[:, p.normal]
    dasar = float(1 - p.penjelas.expected_value[p.normal])
    s, k = sv(x), skor(x)
    print("dasar", round(dasar, 4), "selisih penjumlahan terbesar", float(np.abs(dasar + s.sum(1) - k).max()))
    nama = [arti(f) for f in FITUR_MODEL]
    urut = np.argsort(-np.abs(s).mean(0))
    h = {"dasar": dasar, "jumlah_jendela": len(x), "global": [[nama[i], float(np.abs(s).mean(0)[i])] for i in urut]}
    kelompok = {f"{j}, tertangkap": (y == j) & (k >= .5) for j in ("port_scan", "brute_ssh", "brute_web")}
    kelompok |= {"brute, lolos": np.isin(y, ["brute_ssh", "brute_web"]) & (k < .5), "aplikasi HP, salah alarm": (peran == "aplikasi_hp") & (k >= .5),
                 "normal, benar": (y == "normal") & (k < .5)}
    h["kelompok"] = {}
    for n, m in kelompok.items():
        r = s[m].mean(0)
        t = np.argsort(-np.abs(r))[:5]
        h["kelompok"][n] = {"n": int(m.sum()), "skor": float(k[m].mean()), "pengaruh": [[nama[i], round(float(r[i]), 3), round(float(np.median(x[m][:, i])), 3)] for i in t]}
        print(n, h["kelompok"][n])
    baris = [json.loads(b) for b in (DATA / "olahan/fitur.jsonl").open(encoding="utf-8") if CONTOH[0] in b and CONTOH[1] in b]
    c = np.array([[baris[0]["fitur"][f] for f in FITUR_MODEL]], dtype=np.float32)
    h["contoh"] = {"skor": float(skor(c)[0]), "pengaruh": [[nama[i], float(c[0, i]), float(sv(c)[0, i])] for i in np.argsort(-np.abs(sv(c)[0]))]}
    print("contoh", h["contoh"])
    # ganti 3 fitur dengan nilai tengah pengguna normal di data latih, lalu lihat seberapa jauh skor alert turun
    a = k >= .5
    xa, sa = x[a], s[a]
    tengah = np.median(xl[yl == "normal"], axis=0)
    def ganti(idx):
        z = xa.copy()
        np.put_along_axis(z, idx, tengah[idx], 1)
        return float((k[a] - skor(z)).mean())
    acak = np.random.default_rng(0)
    h["uji_ganti"] = {"alert": int(a.sum()), "tiga_pendorong_teratas": ganti(np.argsort(-sa)[:, :3]), "tiga_alasan_yang_ditampilkan": ganti(np.argsort(-np.abs(sa))[:, :3]),
                      "tiga_acak": float(np.mean([ganti(acak.permuted(np.tile(np.arange(18), (len(xa), 1)), axis=1)[:, :3]) for _ in range(20)]))}
    neg = np.take_along_axis(sa, np.argsort(-np.abs(sa))[:, :3], 1) < 0
    h["alasan_menurunkan"] = {"minimal_satu": float(neg.any(1).mean())}
    print(h["global"][:8], h["uji_ganti"], h["alasan_menurunkan"])
    (HASIL / "xai.json").write_text(json.dumps(h, ensure_ascii=False, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
