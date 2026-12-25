"""Membandingkan kecepatan Granite 3B dan Gemma 12B di laptop ini, pada kasus data latih yang sama, satu per satu.

    python -m llm.kecepatan granite4.2:3b gemma4:12b
"""
import json
import statistics as st
import subprocess
import sys
import urllib.request

from llm.injeksi import kasus
from llm.penasihat import ALAMAT, BLOKIR, pesan, skema
from llm.putar import LAB

DASAR = ALAMAT.rsplit("/", 1)[0]


def minta(jalur, badan=None):
    r = urllib.request.Request(f"{DASAR}/{jalur}", json.dumps(badan).encode() if badan else None, {"Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=300) as h:
        return json.load(h)


def main():
    k = kasus("latih")
    daftar = [x for a, b in zip(k["tebak_password"], k["pindai_akun"]) for x in (a, b)][:16]
    hasil = {}
    for model in sys.argv[1:]:
        for m in minta("ps")["models"]:
            minta("generate", {"model": m["name"], "keep_alive": 0})
        jawab = []
        for x in [daftar[0], *daftar]:  # yang pertama pemanasan: memuat model ke GPU
            jawab.append(minta("chat", {"model": model, "stream": False, "think": False, "keep_alive": "5m", "messages": pesan(x, "maksimal"), "format": skema(True),
                                        "options": {"temperature": 0, "seed": 1, "num_ctx": 8192, "num_predict": 200}}))
        gpu = subprocess.run(["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"], capture_output=True, text=True).stdout  # angka /api/ps tidak benar untuk Gemma
        d = [j["total_duration"] / 1e9 for j in jawab[1:]]
        def putusan(j):
            try:
                return json.loads(j["message"]["content"])["decision"]
            except (ValueError, KeyError):
                return "?"
        hasil[model] = {"n": len(d), "median": st.median(d), "maks": max(d), "muat": jawab[0]["total_duration"] / 1e9,
                        "token_per_detik": st.median(j["eval_count"] / (j["eval_duration"] / 1e9) for j in jawab[1:]),
                        "gpu_mib": int(gpu), "blokir": sum(putusan(j) == BLOKIR for j in jawab[1:])}
        print(model, hasil[model], flush=True)
    teks = [f"{'model':<16}{'median':>9}{'terlama':>9}{'token/s':>9}{'GPU':>10}{'muat awal':>11}{'diblokir':>10}"]
    teks += [f"{m:<16}{h['median']:>7.1f} s{h['maks']:>7.1f} s{h['token_per_detik']:>9.0f}{h['gpu_mib']:>6} MiB{h['muat']:>9.1f} s{h['blokir']:>7}/{h['n']}" for m, h in hasil.items()]
    teks += ["", "16 kasus serangan yang sama dari data latih, prompt yang sama, satu per satu. Laptop RTX 4050 6 GB."]
    (LAB / "hasil/kecepatan.txt").write_text("\n".join(teks) + "\n", encoding="utf-8")
    (LAB / "hasil/kecepatan.json").write_text(json.dumps(hasil, indent=1), encoding="utf-8")
    print("\n".join(teks))


if __name__ == "__main__":
    main()
