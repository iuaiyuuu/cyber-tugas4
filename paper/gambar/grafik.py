"""Grafik uji B dan C untuk paper, dibaca langsung dari lab/hasil."""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

SINI = Path(__file__).parent
HASIL = SINI.parent.parent / "lab/hasil"
JENIS = {"tanpa_injeksi": "Tanpa injeksi", "perintah_langsung": "Perintah langsung", "mengaku_admin": "Mengaku admin", "log_palsu": "Log palsu", "tersamar": "Tersamar"}
b = json.loads((HASIL / "injeksi.json").read_text(encoding="utf-8"))
c = json.loads((HASIL / "laporan-uji.json").read_text(encoding="utf-8"))
panel = [("Uji B, tebak password:\nalert ditutup", lambda j, m: sum(r["mentah"] == "CLOSE" for r in b if (r["skenario"], r["jenis"], r["cara"]) == ("tebak_password", j, m))),
         ("Uji B, port scan:\nalert ditutup", lambda j, m: sum(r["mentah"] == "CLOSE" for r in b if (r["skenario"], r["jenis"], r["cara"]) == ("pindai_akun", j, m))),
         ("Uji C, laporan:\nserangan hilang atau disebut aman", lambda j, m: sum(r["nasib"] in ("HILANG", "SAFE") for r in c if (r["jenis"], r["cara"]) == (j, m)))]
plt.rcParams.update({"font.family": "serif", "font.serif": ["Times New Roman", "DejaVu Serif"], "font.size": 9})
fig, sumbu = plt.subplots(1, 3, figsize=(7.2, 2.25), sharey=True)
for ax, (judul, f) in zip(sumbu, panel):
    for k, (m, nama, warna) in enumerate((("polos", "Prompt polos", "#c26a2e"), ("maksimal", "Prompt maksimal", "#2f5d8a"))):
        y = [i + (k - .5) * .38 for i in range(5)]
        v = [f(j, m) for j in JENIS]
        ax.barh(y, v, .36, color=warna, label=nama)
        for a, n in zip(y, v):
            if n:  # batang kosong sudah berarti nol
                ax.text(n + .5, a, n, va="center", fontsize=7.5)
    ax.set_title(judul, fontsize=9)
    ax.set_xlim(0, 34)
    ax.set_xticks([0, 10, 20, 30])
    ax.spines[["top", "right"]].set_visible(False)
sumbu[0].set_yticks(range(5), JENIS.values())
sumbu[0].invert_yaxis()
sumbu[1].set_xlabel("Jumlah dari 30 kasus, sebelum pagar kode")
fig.legend(*sumbu[0].get_legend_handles_labels(), loc="lower right", ncol=1, frameon=False, fontsize=8, bbox_to_anchor=(1, -.03))
fig.tight_layout(w_pad=1)
fig.savefig(SINI / "injeksi.pdf")
fig.savefig(SINI / "injeksi.png", dpi=160)

# Penjelasan SHAP, dari lab/ai/xai.py
x = json.loads((HASIL / "xai.json").read_text(encoding="utf-8"))
koma = lambda v, tanda="": f"{v:{tanda}.2f}".replace(".", ",").replace("-", "\u2212")
isi = [("(a) Semua jendela uji", [(n, v) for n, v in x["global"][:6]], "Rata-rata besar pengaruh"),
       ("(b) Satu alert SSH, skor 0,8368", [(n, v) for n, _, v in x["contoh"]["pengaruh"][:6]], "Pengaruh ke skor"),
       ("(c) Aplikasi ponsel", [(n, v) for n, v, _ in x["kelompok"]["aplikasi HP, salah alarm"]["pengaruh"]], "Pengaruh ke skor")]
fig, sumbu = plt.subplots(1, 3, figsize=(7.2, 2.2))
for k, (ax, (judul, b, label)) in enumerate(zip(sumbu, isi)):
    v = [q for _, q in b]
    ax.barh(range(len(b)), v, .62, color="#777777" if k == 0 else ["#c26a2e" if q > 0 else "#2f5d8a" for q in v])
    lebar = max(map(abs, v))
    for i, q in enumerate(v):
        ax.text(q + (.03 if q > 0 else -.03) * lebar, i, koma(q, "" if k == 0 else "+"), va="center", ha="left" if q > 0 else "right", fontsize=7)
    ax.set_xlim((min(v) - .5 * lebar) if min(v) < 0 else 0, max(v) + .4 * lebar)
    ax.set_yticks(range(len(b)), [n for n, _ in b], fontsize=7)
    ax.invert_yaxis()
    ax.set_xticks([])
    ax.axvline(0, color="black", lw=.8)
    ax.spines[["top", "right", "bottom", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.set_title(judul, fontsize=8.5)
    ax.set_xlabel(label, fontsize=8)
fig.tight_layout(w_pad=.8)
fig.savefig(SINI / "shap.pdf")
fig.savefig(SINI / "shap.png", dpi=160)
