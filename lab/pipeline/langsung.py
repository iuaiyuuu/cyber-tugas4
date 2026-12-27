"""Membaca eve.json yang terus bertambah, menulis fitur, dan meminta skor ke layanan AI setiap beberapa detik."""
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from pipeline.fitur import Penghitung, baca_flow

DATA = Path(os.environ.get("DATA", "/data"))
SERVER = os.environ.get("SERVER", "172.30.0.10")
LANGKAH = 5  # detik antar perhitungan
AI = os.environ.get("AI", "")  # misalnya http://ai:8000; kosong berarti hanya menulis fitur


def kunci_samaran() -> bytes:
    berkas = DATA / "kunci_samaran"
    if not berkas.exists():
        berkas.write_text(secrets.token_hex(32))
    return berkas.read_text().encode()


def samarkan(ip: str, kunci: bytes) -> str:
    return "ip-" + hmac.new(kunci, ip.encode(), hashlib.sha256).hexdigest()[:12]


def minta_skor(baris: list[dict]) -> list[dict]:
    """Skor dari layanan AI. Hanya IP samaran dan fitur yang dikirim."""
    isi = json.dumps([{"ip_samaran": b["ip_samaran"], "fitur": b["fitur"]} for b in baris]).encode()
    minta = urllib.request.Request(AI + "/nilai", isi, {"Content-Type": "application/json"})
    with urllib.request.urlopen(minta, timeout=3) as r:
        return json.load(r)["hasil"]


def ringkas(skor: dict) -> str:
    return "Alasan: " + ", ".join(f"{a['arti']} {a['nilai']:g}" for a in skor["alasan"])


def batas_reset() -> dict[str, float]:
    """IP penyerang demo dan saat demo di-reset. Trafiknya sebelum saat itu tidak dihitung lagi."""
    try:
        return json.loads((DATA / "respons/reset.json").read_text())
    except (OSError, ValueError):
        return {}


def tulis(jalur: Path, baris: list[dict]) -> None:
    with jalur.open("a", encoding="utf-8") as f:
        f.writelines(json.dumps(b, ensure_ascii=False) + "\n" for b in baris)


def ikuti(jalur: Path):
    """Hasilkan baris utuh yang baru, atau None saat belum ada. Aman bila berkas dibuat ulang."""
    f, sisa = None, b""
    while True:
        if f is None and jalur.exists():
            f, sisa = jalur.open("rb"), b""
        potongan = f.read(1 << 20) if f else b""
        if not potongan:
            if f and (not jalur.exists() or jalur.stat().st_size < f.tell()):
                f.close()
                f = None
            yield None
            continue
        *baris, sisa = (sisa + potongan).split(b"\n")
        yield from baris


def main():
    kunci, hitung = kunci_samaran(), Penghitung()
    keluar = DATA / "olahan" / "fitur.jsonl"
    keluar.parent.mkdir(parents=True, exist_ok=True)
    berikutnya, rusak, reset = time.time() + LANGKAH, 0, batas_reset()
    print("pipeline siap", flush=True)
    for baris in ikuti(DATA / "suricata" / "eve.json"):
        if baris:
            try:
                flow = baca_flow(json.loads(baris), SERVER)
                if flow and flow.mulai >= reset.get(flow.ip, 0):
                    hitung.tambah(flow)
            except (ValueError, KeyError) as e:
                rusak += 1
                print(f"baris dilewati ({rusak}): {e!r}", flush=True)
        elif baris is None:
            time.sleep(0.5)
        kini = time.time()
        if kini >= berikutnya:
            if (baru := batas_reset()) != reset:
                reset = baru
                for ip, sejak in reset.items():
                    lama = hitung.per_ip.pop(ip, ())
                    for flow in lama:
                        if flow.mulai >= sejak:
                            hitung.tambah(flow)
            waktu = datetime.fromtimestamp(kini, timezone.utc).isoformat()
            baris = [{"waktu": waktu, "ip": ip, "ip_samaran": samarkan(ip, kunci), "fitur": fitur}
                     for ip, fitur, _ in hitung.ambil(kini)]
            tulis(keluar, baris)
            if AI and baris:
                try:
                    skor = minta_skor(baris)
                    tulis(keluar.with_name("skor.jsonl"),
                          [{"sumber": "ai_lab", "waktu": waktu, "ip": b["ip"], **s, "alasan_ringkas": ringkas(s)} for b, s in zip(baris, skor, strict=True)])
                except (OSError, ValueError, KeyError) as e:
                    print(f"AI tidak menjawab, jendela {waktu} tidak dinilai: {e!r}", flush=True)
            berikutnya = kini + LANGKAH


if __name__ == "__main__":
    main()
