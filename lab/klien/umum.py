import json
import os
from datetime import datetime, timezone
from pathlib import Path

SERVER = os.environ.get("SERVER", "172.30.0.10")
if SERVER != "172.30.0.10":
    raise SystemExit("Klien lab hanya boleh mengarah ke server tiruan 172.30.0.10")
WEB = f"http://{SERVER}"
IP_SAYA = os.environ.get("IP_SAYA", "")
AKUN = json.load(open("/app/akun_fiktif.json", encoding="utf-8"))


def sekarang() -> str:
    return datetime.now(timezone.utc).isoformat()


def tulis_label(jenis: str, mulai: str, port_sumber: list[int], **lain) -> None:
    """Kunci jawaban serangan. Port sumber dicatat supaya
    flow serangan tetap bisa dibedakan dari flow normal pada IP yang sama. Hanya dipakai saat membuat dataset, tidak pernah dibaca pipeline langsung."""
    Path("/data/label").mkdir(parents=True, exist_ok=True)
    isi = {"jenis": jenis, "ip": IP_SAYA, "mulai": mulai, "selesai": sekarang(), "port_sumber": port_sumber, **lain}
    with open(f"/data/label/serangan-{IP_SAYA}.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(isi) + "\n")
    print(json.dumps({**isi, "port_sumber": f"{len(port_sumber)} port"}))
