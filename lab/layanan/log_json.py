"""Pencatat log JSON satu baris per kejadian.

Isi yang dikirim klien (username, User-Agent) dicatat apa adanya karena akan
dipakai untuk uji prompt injection. json.dumps mengubah baris baru menjadi \\n,
jadi satu kejadian tidak bisa menyamar menjadi dua baris. Password tidak dicatat.
"""
import json
from datetime import datetime, timezone
from pathlib import Path

BATAS = 512


def catat(berkas: str, **isi) -> None:
    isi = {k: v[:BATAS] if isinstance(v, str) else v for k, v in isi.items()}
    baris = {"waktu": datetime.now(timezone.utc).isoformat(), **isi}
    jalur = Path("/data/layanan") / berkas
    jalur.parent.mkdir(parents=True, exist_ok=True)
    with jalur.open("a", encoding="utf-8") as f:
        f.write(json.dumps(baris, ensure_ascii=False) + "\n")
