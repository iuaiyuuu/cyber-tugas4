"""Mengumpulkan data untuk melatih atau menguji model.

Setiap sesi memakai IP sendiri, jadi sisa serangan tidak terbawa ke sesi lain. Putaran latih dan uji
dijalankan terpisah dengan acakan berbeda. Contoh: python kumpul.py latih
"""
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

LAB = Path(__file__).parent
DATA = LAB / "data"
BAGIAN = ("suricata", "layanan", "label")
DURASI = 720  # detik, lebih panjang dari jendela 600 detik
PUTARAN = {"latih": (1, 100), "uji": (2, 180)}  # (benih acak, IP pertama)


def jalankan(*arg, **opsi):
    return subprocess.run(arg, cwd=LAB, check=True, text=True, capture_output=True, **opsi).stdout


def rencana(nama: str, r: random.Random) -> list[tuple[str, bool, str]]:
    """Daftar (peran, serangan?, perintah)."""
    def normal(argumen, durasi=DURASI):
        return f"python -m klien.normal {argumen} --durasi {durasi}"

    def lambat(jenis, jeda):
        jeda = round(jeda, 1)
        return f"python -m klien.serangan {jenis} --jumlah {int(DURASI * 0.9 / (jeda + 0.1))} --jeda {jeda}{gaya(jenis)}"

    def gaya(jenis):
        if jenis == "port_scan":
            return ""
        web = f" --buka-dulu {r.choice([0, 0.3, 0.8])} --per-koneksi {r.randint(1, 4)}" if jenis == "brute_web" else ""
        return f" --goyang {r.uniform(0.05, 0.9):.2f}" + web

    def cepat(jenis):
        n = {"port_scan": (150, 1000), "brute_web": (40, 300), "brute_ssh": (20, 100)}[jenis]
        return " && ".join(f"sleep {r.randint(5, 40) if i == 0 else r.randint(90, 180)} && "
                           f"python -m klien.serangan {jenis} --jumlah {r.randint(*n)}{gaya(jenis)}" for i in range(3))

    sesi = []
    for _ in range(4):
        sesi.append(("rumah", False, normal(f"--mahasiswa 1 --jeda {r.randint(8, 30)}")))
    for _ in range(3):
        sesi.append(("wifi", False, normal(f"--mahasiswa {r.randint(4, 40)} --jeda {r.randint(12, 25)}")))
        sesi.append(("staf", False, normal(f"--mahasiswa 1 --staf 1 --jeda {r.randint(15, 40)}")))
    if nama == "uji":  # jenis pengguna yang tidak pernah ada di data latih
        sesi += [("aplikasi_hp", False, normal(f"--aplikasi 1 --jeda {r.randint(8, 25)}")) for _ in range(3)]
    for i in range(3):
        if i == 2:
            sesi.append(("backup_ssh", False, normal(f"--staf 1 --jeda {r.randint(6, 20)}")))
            sesi.append(("pemantau", False, normal(f"--pemantau 1 --jeda {r.randint(5, 30)}")))
            continue
        sesi.append(("krs", False, f"({normal('--mahasiswa 10 --jeda 20')}) & sleep {r.randint(30, 300)}; "
                     f"{normal(f'--mahasiswa {r.randint(50, 90)} --jeda {r.randint(4, 7)}', 120)}; wait"))
        sesi.append(("backup_ssh", False, normal(f"--staf 1 --jeda {r.randint(6, 20)}")))
        sesi.append(("pemantau", False, normal(f"--pemantau 1 --jeda {r.randint(5, 30)}")))
    for jenis in ("port_scan", "brute_web", "brute_ssh"):
        sesi += [("penyerang", True, cepat(jenis)) for _ in range(3)]
        sesi += [("penyerang", True, lambat(jenis, r.uniform(1, 15))) for _ in range(4)]
        if nama == "uji":  # lebih lambat dari apa pun di data latih
            sesi += [("penyerang_ekstra", True, lambat(jenis, r.uniform(20, 28))) for _ in range(2)]
        campur = cepat(jenis) if jenis == "brute_web" else lambat(jenis, r.uniform(3, 12))
        sesi.append(("wifi_disusupi", True, f"({normal('--mahasiswa 15 --jeda 20')}) & {campur}; k=$?; wait; exit $k"))
    return sesi


def main():
    nama = sys.argv[1]
    benih, ip_awal = PUTARAN[nama]
    tujuan = DATA / nama
    if tujuan.exists():
        raise SystemExit(f"{tujuan} sudah ada. Pindahkan atau hapus dulu.")
    if any((DATA / b).exists() for b in BAGIAN):
        raise SystemExit("Data lab lama masih ada di folder data. Pindahkan atau jalankan: python uji.py reset")
    jalankan("docker", "compose", "up", "-d", "--build", "--wait", "portal", "ssh", "suricata")
    time.sleep(8)
    daftar, info = rencana(nama, random.Random(benih)), {}
    print(f"{nama}: {len(daftar)} sesi, sekitar {DURASI // 60} menit", flush=True)
    try:
        for i, (peran, serangan, perintah) in enumerate(daftar):
            ip = f"172.30.0.{ip_awal + i}"
            jalankan("docker", "run", "-d", "--init", "--name", f"lab-sesi-{i}", "--network", "lab-tugas4_kampus",
                     "--ip", ip, "-e", f"IP_SAYA={ip}", "-v", f"{DATA}:/data", "lab-tugas4", "sh", "-c", perintah)
            info[ip] = {"peran": peran, "serangan": serangan, "perintah": perintah}
        gagal = []
        for i, ip in enumerate(info):
            kode = jalankan("docker", "wait", f"lab-sesi-{i}").strip()
            if kode != "0":
                gagal.append(f"{ip} keluar dengan kode {kode}")
            if info[ip]["serangan"] and not (DATA / "label" / f"serangan-{ip}.jsonl").exists():
                gagal.append(f"{ip} tidak punya label")
        time.sleep(70)  # tunggu flow terakhir tercatat
        if gagal:
            raise SystemExit("Data tidak dipakai: " + "; ".join(gagal))
    finally:
        for i in range(len(info)):
            subprocess.run(["docker", "rm", "-f", f"lab-sesi-{i}"], capture_output=True)
    jalankan("docker", "compose", "down")
    tujuan.mkdir()
    for b in BAGIAN:
        shutil.move(DATA / b, tujuan / b)
    (tujuan / "sesi.json").write_text(json.dumps(info, indent=1), encoding="utf-8")
    print(jalankan(sys.executable, "-m", "pipeline.dataset", env={**os.environ, "DATA": str(tujuan)}), flush=True)


main()
