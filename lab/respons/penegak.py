"""Menerapkan daftar blokir ke firewall server tiruan (nftables).

Berjalan di ruang jaringan server saja, jadi tidak bisa memengaruhi laptop. Tiap blokir punya batas waktu di
kernel, sehingga tetap berakhir walaupun program ini mati.
"""
import json
import subprocess
import time
from pathlib import Path

from respons.keputusan import ip_sah

BERKAS = Path("/data/respons/blokir.json")
KEBIJAKAN = json.loads((Path(__file__).parent / "kebijakan.json").read_text(encoding="utf-8"))
ATURAN = """table inet lab
delete table inet lab
table inet lab {
  set blokir { type ipv4_addr; flags timeout; }
  chain masuk { type filter hook input priority -10; policy accept; ip saddr @blokir counter drop; }
}
"""


def nft(teks: str) -> None:
    subprocess.run(["nft", "-f", "-"], input=teks, text=True, check=True)


def main():
    nft(ATURAN)
    print("penegak siap", flush=True)
    aktif: dict[str, float] = {}
    while True:
        try:
            ingin = json.loads(BERKAS.read_text()) if BERKAS.exists() else {}
        except ValueError:
            ingin = aktif
        kini = time.time()
        ingin = {ip: s for ip, s in ingin.items()
                 if s > kini and ip_sah(ip, KEBIJAKAN) and ip not in KEBIJAKAN["daftar_putih"]}
        for ip in aktif.keys() - ingin.keys():
            if aktif[ip] > kini:  # dilepas analis; yang habis waktunya sudah dihapus kernel
                subprocess.run(["nft", "delete", "element", "inet", "lab", "blokir", f"{{ {ip} }}"], check=False)
            print("lepas", ip, flush=True)
        for ip in ingin.keys() - aktif.keys():
            nft(f"add element inet lab blokir {{ {ip} timeout {max(1, round(ingin[ip] - kini))}s }}\n")
            print("blokir", ip, flush=True)
        aktif = ingin
        time.sleep(1)


main()
