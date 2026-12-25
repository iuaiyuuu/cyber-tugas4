"""Membandingkan blokir langsung dan respons bertahap dengan memutar ulang data uji.

Tiap sesi (satu IP) dinilai sendiri-sendiri. Batas jumlah blokir otomatis tidak dipakai karena 51 sesi uji
direkam bersamaan. Ini putar ulang: trafik setelah blokir tetap seperti rekaman, tidak ikut berubah.
"""
import json
from pathlib import Path

import numpy as np

from ai.latih import DATA, HASIL, alert_suricata, muat
from ai.penilai import FITUR_MODEL, Penilai, tingkat
from pipeline.fitur import NAMA_FITUR, detik
from respons.keputusan import BLOKIR, TANYA, putuskan

KEBIJAKAN = json.loads(Path("/app/respons/kebijakan.json").read_text(encoding="utf-8"))
BERSAMA = {"wifi", "krs", "wifi_disusupi"}


def putar(kejadian, tindakan):
    """kejadian: (waktu, tingkat) berurutan. Menghasilkan waktu blokir dan waktu pertama analis ditanya."""
    blokir, tanya, bebas = [], None, 0
    for t, isi in kejadian:
        if t < bebas:
            continue
        hasil = tindakan(isi)
        if hasil == BLOKIR:
            blokir.append(t)
            bebas = t + KEBIJAKAN["durasi_blokir_detik"] + KEBIJAKAN["masa_tenang_detik"]
        elif hasil == TANYA and tanya is None:
            tanya = t
    return blokir, tanya


def main():
    sesi, baris, x, _, ip = muat("uji")
    penilai = Penilai()
    s = 1 - penilai.peluang(x[:, [NAMA_FITUR.index(f) for f in FITUR_MODEL]])[:, penilai.normal]
    t = np.array([float(b["waktu"]) for b in baris])
    alert = alert_suricata("uji")
    kebijakan = {**KEBIJAKAN, "daftar_putih": [], "ip_bersama": [i for i, v in sesi.items() if v["peran"] in BERSAMA]}
    cara = {
        "Suricata, blokir langsung": lambda i, a: BLOKIR,
        "AI >= 0.5, blokir langsung": lambda i, a: BLOKIR if a != "rendah" else None,
        "AI >= 0.9, blokir langsung": lambda i, a: BLOKIR if a == "tinggi" else None,
        "Bertahap (sistem kita)": lambda i, a: putuskan(a, i, kebijakan, 0)[0],
    }
    h = {}
    for nama, f in cara.items():
        r = []
        for i, v in sesi.items():
            mulai = 0
            if v["serangan"]:
                mulai = min(detik(json.loads(b)["mulai"]) for b in (DATA / "uji/label" / f"serangan-{i}.jsonl").open())
            if nama.startswith("Suricata"):
                kejadian = [(w, "alert") for w in sorted(alert[i]) if w >= mulai]
            else:
                m = (ip == i) & (t >= mulai)
                kejadian = sorted((w, tingkat(round(float(q), 4))) for w, q in zip(t[m], s[m]))
            b, tanya = putar(kejadian, lambda a: f(i, a))
            r.append({"ip": i, "peran": v["peran"], "serangan": v["serangan"], "bersama": v["peran"] in BERSAMA,
                      "blokir": len(b), "detik_blokir": round(b[0] - mulai, 1) if b and mulai else None, "tanya": tanya is not None})
        normal, serang = [q for q in r if not q["serangan"]], [q for q in r if q["serangan"]]
        sendiri = [q for q in serang if not q["bersama"]]
        waktu = [q["detik_blokir"] for q in sendiri if q["blokir"]]
        h[nama] = {
            "normal": len(normal), "normal_diblokir": sum(q["blokir"] > 0 for q in normal),
            "normal_bersama_diblokir": sum(q["blokir"] > 0 and q["bersama"] for q in normal),
            "normal_ke_analis": sum(q["tanya"] and not q["blokir"] for q in normal),
            "wifi_disusupi": len(serang) - len(sendiri), "wifi_disusupi_diblokir": sum(q["blokir"] > 0 for q in serang if q["bersama"]),
            "penyerang": len(sendiri), "penyerang_diblokir": sum(q["blokir"] > 0 for q in sendiri),
            "penyerang_ke_analis": sum(q["tanya"] and not q["blokir"] for q in sendiri),
            "penyerang_lolos": sum(not q["tanya"] and not q["blokir"] for q in sendiri),
            "median_detik_blokir": float(np.median(waktu)) if waktu else None, "rincian": r}
    (HASIL / "respons.json").write_text(json.dumps(h, indent=1), encoding="utf-8")
    a = next(iter(h.values()))
    teks = [f"Satuan: sesi. Normal {a['normal']} (5 di antaranya IP bersama), Wi-Fi disusupi {a['wifi_disusupi']}, penyerang {a['penyerang']}", "",
            f"{'':<28}{'NORMAL':^24}{'WI-FI':^12}{'PENYERANG':^34}",
            f"{'cara':<28}{'diblokir':>9}{'bersama':>8}{'analis':>7}{'diblokir':>12}{'diblokir':>11}{'analis':>8}{'lolos':>7}{'detik':>8}"]
    for n, q in h.items():
        teks.append(f"{n:<28}{q['normal_diblokir']:>9}{q['normal_bersama_diblokir']:>8}{q['normal_ke_analis']:>7}{q['wifi_disusupi_diblokir']:>12}"
                    f"{q['penyerang_diblokir']:>11}{q['penyerang_ke_analis']:>8}{q['penyerang_lolos']:>7}{q['median_detik_blokir'] or 0:>8.1f}")
    teks += ["", "analis = hanya sampai ke antrean analis, belum diblokir. detik = median dari awal serangan sampai blokir."]
    (HASIL / "respons.txt").write_text("\n".join(teks) + "\n", encoding="utf-8")
    print("\n".join(teks))


if __name__ == "__main__":
    main()
