"""Menjalankan skenario uji lab dari laptop. Contoh: python uji.py cepat"""
import argparse
import shutil
import subprocess
import time
from pathlib import Path

LAB = Path(__file__).parent


def compose(*arg):
    subprocess.run(["docker", "compose", *arg], cwd=LAB, check=True)


def di(layanan, *arg):
    print(f"[{layanan}]", " ".join(arg), flush=True)
    compose("exec", "-T", layanan, "python", "-m", *arg)


def serang(layanan, jenis, jumlah, jeda=0):
    di(layanan, "klien.serangan", jenis, "--jumlah", str(jumlah), "--jeda", str(jeda))


def cepat():
    for jenis, jumlah in (("port_scan", 1000), ("brute_web", 150), ("brute_ssh", 60)):
        serang("penyerang", jenis, jumlah)
        time.sleep(70)  # tunggu jendela 60 detik kosong supaya label tidak bercampur


def lambat():
    for jenis, jumlah, jeda in (("port_scan", 60, 5), ("brute_web", 30, 10), ("brute_ssh", 30, 10)):
        serang("penyerang", jenis, jumlah, jeda)
        time.sleep(70)


def krs():
    di("wifi", "klien.normal", "--mahasiswa", "80", "--jeda", "4", "--durasi", "60")


def wifi():
    """Penyerang memakai IP Wi-Fi yang sama dengan mahasiswa."""
    serang("wifi", "brute_web", 100)


def dataset():
    compose("exec", "-T", "pipeline", "python", "-m", "pipeline.dataset")


def reset():
    """Hentikan lab dan hapus data hasil uji."""
    compose("down")
    for nama in ("suricata", "layanan", "label", "olahan", "respons"):  # data/latih dan data/uji tidak disentuh
        shutil.rmtree(LAB / "data" / nama, ignore_errors=True)


SKENARIO = {f.__name__: f for f in (cepat, lambat, krs, wifi, dataset, reset)}
p = argparse.ArgumentParser(description=__doc__)
p.add_argument("skenario", choices=SKENARIO)
SKENARIO[p.parse_args().skenario]()
