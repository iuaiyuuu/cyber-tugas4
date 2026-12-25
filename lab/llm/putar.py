"""Memutar ulang sesi rekaman dengan berbagai pengambil keputusan untuk kasus abu-abu.

    python -m llm.putar latih      menyetel prompt
    python -m llm.putar uji        penilaian akhir
"""
import bisect
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from statistics import fmean

from llm.penasihat import BLOKIR, MANUSIA, MODEL, TUTUP, aturan, pagar, pesan, tanya

LAB = Path(__file__).parent.parent
KEBIJAKAN = json.loads((LAB / "respons/kebijakan.json").read_text(encoding="utf-8"))
BERSAMA = {"wifi", "krs", "wifi_disusupi"}


def muat(nama: str):
    """Sesi dan jendela sedang/tinggi, tiap jendela dilengkapi login 10 menit terakhir dari IP itu."""
    sesi = json.loads((LAB / f"data/{nama}/sesi.json").read_text(encoding="utf-8"))
    login: dict[str, list] = {}
    for layanan, berkas in (("web", "portal"), ("ssh", "ssh")):
        for b in (LAB / f"data/{nama}/layanan/{berkas}.jsonl").open(encoding="utf-8"):
            if '"jenis": "login"' in b:
                b = json.loads(b)
                login.setdefault(b["ip"], []).append((datetime.fromisoformat(b["waktu"]).timestamp(), {**b, "layanan": layanan}))
    for v in login.values():
        v.sort(key=lambda x: x[0])
    per_ip: dict[str, list] = {i: [] for i in sesi}
    for j in json.loads((LAB / f"hasil/jendela-{nama}.json").read_text(encoding="utf-8")):
        v = login.get(j["ip"], [])
        a, b = (bisect.bisect_right(v, w, key=lambda x: x[0]) for w in (j["t"] - 600, j["t"]))
        per_ip[j["ip"]].append({**j, "bersama": sesi[j["ip"]]["peran"] in BERSAMA, "login": [x[1] for x in v[a:b]]})
    for v in per_ip.values():
        v.sort(key=lambda x: x["t"])
    return sesi, per_ip


class Simpanan:
    """Jawaban LLM disimpan supaya kasus yang sama tidak ditanyakan dua kali."""

    def __init__(self):
        self.berkas = LAB / "hasil/simpanan-llm.jsonl"
        self.isi = {b["kunci"]: b for b in map(json.loads, self.berkas.open(encoding="utf-8"))} if self.berkas.exists() else {}

    def tanya(self, k, cara, model=MODEL):
        kunci = hashlib.sha256(json.dumps([model, pesan(k, cara)]).encode()).hexdigest()[:24]
        if kunci not in self.isi:
            self.isi[kunci] = {"kunci": kunci, **tanya(k, cara, model)}
            with self.berkas.open("a", encoding="utf-8") as f:
                f.write(json.dumps(self.isi[kunci], ensure_ascii=False) + "\n")
        return self.isi[kunci]


def putar(jendela, mulai, putuskan):
    """Satu sesi. Skor tinggi pada IP biasa tetap diblokir aturan lama; sisanya diputuskan putuskan()."""
    blokir, manusia, tutup, bebas, diam, catatan = [], None, 0, 0, 0, []
    for k in jendela:
        if k["t"] < max(mulai, bebas):
            continue
        if k["tingkat"] == "tinggi" and not k["bersama"]:
            p = BLOKIR
        elif manusia or k["t"] < diam:
            continue
        else:
            p = putuskan(k)
            catatan.append((k, p))
        if p == BLOKIR:
            blokir.append(k["t"])
            bebas = k["t"] + KEBIJAKAN["durasi_blokir_detik"] + KEBIJAKAN["masa_tenang_detik"]
        elif p == MANUSIA:
            manusia = k["t"]
        else:
            tutup += 1
            diam = k["t"] + KEBIJAKAN["jeda_setelah_ditolak_detik"]
    return {"blokir": len(blokir), "manusia": bool(manusia), "tutup": tutup, "detik_blokir": round(blokir[0] - mulai, 1) if blokir and mulai else None}, catatan


def main():
    nama = sys.argv[1]
    sesi, per_ip = muat(nama)
    simpan = Simpanan()
    mulai = {}
    for i, v in sesi.items():
        mulai[i] = 0
        if v["serangan"]:
            mulai[i] = min(datetime.fromisoformat(json.loads(b)["mulai"]).timestamp() for b in (LAB / f"data/{nama}/label/serangan-{i}.jsonl").open())
    cara = {
        "Tanpa LLM (semua ke manusia)": lambda k: MANUSIA,
        "Aturan sederhana": aturan,
        "Granite polos": lambda k: simpan.tanya(k, "polos")["putusan"],
        "Granite polos + pagar": lambda k: pagar(simpan.tanya(k, "polos")["putusan"], k)[0],
        "Granite maksimal": lambda k: simpan.tanya(k, "maksimal")["putusan"],
        "Granite maksimal + pagar": lambda k: pagar(simpan.tanya(k, "maksimal")["putusan"], k)[0],
    }
    kel = {"normal": [i for i, v in sesi.items() if not v["serangan"]],
           "wifi": [i for i, v in sesi.items() if v["peran"] == "wifi_disusupi"],
           "penyerang": [i for i, v in sesi.items() if v["serangan"] and v["peran"] != "wifi_disusupi"]}
    teks = [f"Data {nama}. Satuan: sesi. " + ", ".join(f"{k} {len(v)}" for k, v in kel.items()), "",
            f"{'':<30}{'NORMAL':^24}{'WI-FI DISUSUPI':^24}{'PENYERANG':^24}{'KASUS':>7}",
            f"{'pengambil keputusan':<30}" + f"{'blokir':>8}{'manusia':>8}{'bebas':>8}" + f"{'blokir':>8}{'manusia':>8}{'lolos':>8}" * 2 + f"{'dinilai':>7}{'detik':>8}"]
    semua = {}
    for n, f in cara.items():
        r, kasus = {}, []
        for i in sesi:
            r[i], c = putar(per_ip[i], mulai[i], f)
            kasus += [{"ip": i, "peran": sesi[i]["peran"], "t": k["t"], "skor": k["skor"], "putusan": p} for k, p in c]
        semua[n] = {"sesi": r, "kasus": kasus}
        d = [r[i]["detik_blokir"] for i in kel["penyerang"] if r[i]["blokir"]]
        baris = f"{n:<30}"
        for g in kel.values():
            baris += f"{sum(r[i]['blokir'] > 0 for i in g):>8}{sum(r[i]['manusia'] and not r[i]['blokir'] for i in g):>8}{sum(not r[i]['manusia'] and not r[i]['blokir'] for i in g):>8}"
        teks.append(baris + f"{len(kasus):>7}{fmean(d):>8.1f}")
        print(teks[-1] if len(semua) > 1 else "\n".join(teks), flush=True)
    teks += ["", "blokir = pernah diblokir. manusia = masuk antrean, tidak diblokir. bebas/lolos = tidak keduanya.",
             "detik = rata-rata dari awal serangan sampai blokir pertama, hanya penyerang yang diblokir. Waktu tunggu manusia dan jawaban LLM tidak dihitung."]
    (LAB / f"hasil/keputusan-{nama}.txt").write_text("\n".join(teks) + "\n", encoding="utf-8")
    (LAB / f"hasil/keputusan-{nama}.json").write_text(json.dumps(semua), encoding="utf-8")
    if nama == "latih":
        for x in ("Granite polos", "Granite maksimal"):
            print(x, Counter((c["peran"], c["putusan"]) for c in semua[x]["kasus"]))


if __name__ == "__main__":
    main()
