"""Menyusun kasus untuk Granite dari berkas data: fitur terbaru dan login 10 menit terakhir satu IP."""
import json
from datetime import datetime
from pathlib import Path

DATA = Path("/data")
EKOR = 3_000_000  # byte terakhir yang dibaca; cukup untuk 10 menit di lab


def ekor(jalur: Path):
    if not jalur.exists():
        return
    with jalur.open("rb") as f:
        ukuran = f.seek(0, 2)
        f.seek(max(0, ukuran - EKOR))
        baris = f.read().split(b"\n")
    for b in baris[1 if ukuran > EKOR else 0:]:
        try:
            yield json.loads(b)
        except ValueError:  # baris kosong atau belum selesai ditulis
            continue


def susun(ip: str, jenis: str, skor: float, waktu: datetime, bersama: bool) -> dict | None:
    t, fitur, login = waktu.timestamp(), None, []
    reset = DATA / "respons/reset.json"  # demo di-reset: login sebelum saat itu tidak ikut dinilai
    awal = max(t - 600, json.loads(reset.read_text()).get(ip, 0) if reset.exists() else 0)
    for b in ekor(DATA / "olahan/fitur.jsonl"):
        if b["ip"] == ip and datetime.fromisoformat(b["waktu"]).timestamp() <= t:
            fitur = b["fitur"]
    for layanan, berkas in (("web", "portal"), ("ssh", "ssh")):
        for b in ekor(DATA / f"layanan/{berkas}.jsonl"):
            if b["jenis"] == "login" and b["ip"] == ip and awal < datetime.fromisoformat(b["waktu"]).timestamp() <= t:
                login.append({**b, "layanan": layanan})
    login.sort(key=lambda b: b["waktu"])
    return fitur and {"jenis": jenis, "skor": skor, "bersama": bersama, "fitur": fitur, "login": login}
