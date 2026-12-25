"""Trafik normal: mahasiswa di balik satu IP, staf yang memakai SSH, dan pemantau yang mengecek portal berkala."""
import argparse
import asyncio
import random
import time

import asyncssh
import httpx

from klien.umum import AKUN, SERVER, WEB

UA = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0", "Mozilla/5.0 (Linux; Android 14) Chrome/131.0 Mobile",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) Safari/604.1", "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"]


async def mahasiswa(akhir: float, jeda: float):
    user, sandi = random.choice(list(AKUN["portal"].items()))
    await asyncio.sleep(random.uniform(0, jeda))
    while time.time() < akhir:
        try:
            async with httpx.AsyncClient(base_url=WEB, headers={"User-Agent": random.choice(UA)}, timeout=10) as c:
                await c.get("/")
                if random.random() < 0.08:  # salah ketik password itu wajar
                    await c.post("/login", data={"username": user, "password": "salah-ketik"})
                await c.post("/login", data={"username": user, "password": sandi})
                for jalur in random.choices(["/jadwal", "/krs", "/"], k=random.randint(1, 4)):
                    await asyncio.sleep(random.uniform(0.2, jeda / 4))
                    await c.get(jalur)
        except httpx.HTTPError as e:
            print("web:", type(e).__name__)
        await asyncio.sleep(random.expovariate(1 / jeda))


async def staf(akhir: float, jeda: float):
    user, sandi = next(iter(AKUN["ssh"].items()))
    while time.time() < akhir:
        try:
            async with asyncssh.connect(SERVER, username=user, password=sandi, known_hosts=None, client_keys=None) as c:
                await c.run("status")
                await asyncio.sleep(random.uniform(1, 5))
        except (OSError, asyncssh.Error) as e:
            print("ssh:", type(e).__name__)
        await asyncio.sleep(random.expovariate(1 / jeda))


async def pemantau(akhir: float, jeda: float):
    """Pengecek otomatis yang sah. Polanya teratur, mirip serangan lambat."""
    halaman, goyang = random.sample(["/", "/jadwal", "/krs"], random.randint(1, 3)), random.uniform(0.02, 0.3)
    while time.time() < akhir:
        try:
            async with httpx.AsyncClient(base_url=WEB, headers={"User-Agent": "pemantau-kampus/1.0"}, timeout=10) as c:
                for jalur in halaman:
                    await c.get(jalur)
        except httpx.HTTPError as e:
            print("web:", type(e).__name__)
        await asyncio.sleep(jeda * random.uniform(1 - goyang, 1 + goyang))


async def aplikasi(akhir: float, jeda: float):
    """Aplikasi HP yang masuk ulang dan menyegarkan jadwal di latar belakang."""
    user, sandi = random.choice(list(AKUN["portal"].items()))
    while time.time() < akhir:
        try:
            async with httpx.AsyncClient(base_url=WEB, headers={"User-Agent": "KampusApp/2.1 (Android 14)"}, timeout=10) as c:
                await c.post("/login", data={"username": user, "password": sandi})
                await c.get("/jadwal")
        except httpx.HTTPError as e:
            print("web:", type(e).__name__)
        await asyncio.sleep(jeda * random.uniform(0.6, 1.4))


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--mahasiswa", type=int, default=0)
    p.add_argument("--staf", type=int, default=0)
    p.add_argument("--pemantau", type=int, default=0)
    p.add_argument("--aplikasi", type=int, default=0)
    p.add_argument("--jeda", type=float, default=20, help="rata-rata detik antar kunjungan")
    p.add_argument("--durasi", type=float, default=0, help="detik; 0 berarti terus")
    a = p.parse_args()
    akhir = time.time() + a.durasi if a.durasi else float("inf")
    await asyncio.gather(*[mahasiswa(akhir, a.jeda) for _ in range(a.mahasiswa)],
                         *[staf(akhir, a.jeda) for _ in range(a.staf)],
                         *[pemantau(akhir, a.jeda) for _ in range(a.pemantau)],
                         *[aplikasi(akhir, a.jeda) for _ in range(a.aplikasi)])


asyncio.run(main())
