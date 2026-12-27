"""Mengosongkan riwayat hari ini di meja analis dan alert 24 jam terakhir di Wazuh.

Riwayat dipindah ke audit-arsip.jsonl. Alert Wazuh disalin dulu ke wazuh-arsip-*.jsonl, baru dihapus dari Wazuh.
"""
import base64
import json
import os
import ssl
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

from llm.laporan import WIB


IP_DEMO = ("172.30.0.66", "172.30.0.67", "172.30.0.68", "172.30.0.50")  # sumber serangan di file bat


def tandai(folder: Path) -> None:
    """Minta pipeline dan Granite melupakan trafik IP demo sampai saat ini."""
    sementara = folder / "reset.tmp"
    sementara.write_text(json.dumps(dict.fromkeys(IP_DEMO, time.time())))
    sementara.replace(folder / "reset.json")


def kosongkan(folder: Path) -> int:
    berkas = folder / "audit.jsonl"
    if not berkas.exists():
        return 0
    hari = datetime.now(WIB).date()
    pindah, tetap = [], []
    for b in berkas.read_text(encoding="utf-8").splitlines():
        try:
            baru = datetime.fromisoformat(json.loads(b)["waktu"]).astimezone(WIB).date() == hari
        except (ValueError, KeyError, TypeError):
            baru = False
        (pindah if baru else tetap).append(b + "\n")
    with (folder / "audit-arsip.jsonl").open("a", encoding="utf-8") as f:
        f.writelines(pindah)
    berkas.write_text("".join(tetap), encoding="utf-8")
    return len(pindah)


def minta(jalur: str, isi: dict) -> dict:
    sandi = base64.b64encode(f"admin:{os.environ.get('INDEXER_PASSWORD', 'SecretPassword')}".encode()).decode()
    r = urllib.request.Request("https://wazuh.indexer:9200/" + jalur, json.dumps(isi).encode(),
                               {"Content-Type": "application/json", "Authorization": "Basic " + sandi})
    with urllib.request.urlopen(r, timeout=60, context=ssl.create_default_context(cafile="/run/root-ca.pem")) as j:
        return json.load(j)


def kosongkan_wazuh(folder: Path) -> int:
    """Hanya alert yang sudah tersalin ke arsip yang dihapus. Diulang karena sekali ambil maksimal 5000."""
    arsip = folder / f"wazuh-arsip-{datetime.now(WIB):%Y%m%d-%H%M%S}.jsonl"
    jumlah = 0
    while alert := minta("wazuh-alerts-*/_search", {"size": 5000, "query": {"range": {"timestamp": {"gte": "now-24h"}}}})["hits"]["hits"]:
        with arsip.open("a", encoding="utf-8") as f:
            f.writelines(json.dumps({k: a[k] for k in ("_index", "_id", "_source")}, ensure_ascii=False) + "\n" for a in alert)
        hapus = minta("wazuh-alerts-*/_delete_by_query?refresh=true", {"query": {"ids": {"values": [a["_id"] for a in alert]}}})
        if hapus["deleted"] != len(alert):
            raise RuntimeError(f"hanya {hapus['deleted']} dari {len(alert)} alert yang terhapus")
        jumlah += len(alert)
    return jumlah


if __name__ == "__main__":
    folder = Path("/data/respons")
    if sys.argv[1:] == ["tandai"]:
        tandai(folder)
        sys.exit()
    print(kosongkan(folder), "baris riwayat hari ini dipindah ke arsip.")
    try:
        print(kosongkan_wazuh(folder), "alert Wazuh 24 jam terakhir dipindah ke arsip.")
    except Exception as e:  # dashboard tetap dikosongkan walaupun Wazuh belum siap
        print("Alert Wazuh belum terkosongkan:", e)
