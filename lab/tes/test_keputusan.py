import json
import unittest
from pathlib import Path

from respons.keputusan import BLOKIR, CATAT, TANYA, putuskan, tolak_manual

K = json.loads((Path(__file__).parent.parent / "respons/kebijakan.json").read_text(encoding="utf-8"))


class TesKeputusan(unittest.TestCase):
    def cek(self, harapan, tingkat, ip, terakhir=0):
        self.assertEqual(putuskan(tingkat, ip, K, terakhir)[0], harapan)

    def test_bertahap(self):
        self.cek(CATAT, "rendah", "172.30.0.66")
        self.cek(TANYA, "sedang", "172.30.0.66")
        self.cek(BLOKIR, "tinggi", "172.30.0.66")

    def test_ip_bersama_tidak_pernah_otomatis(self):
        self.cek(TANYA, "tinggi", K["ip_bersama"][0])

    def test_daftar_putih_dan_ip_asing(self):
        for ip in (*K["daftar_putih"], "8.8.8.8", "bukan-ip", "172.30.0.66; rm -rf /"):
            self.cek(CATAT, "tinggi", ip)

    def test_blokir_manual_dibatasi(self):
        self.assertEqual(tolak_manual("172.30.0.66", K), "")
        for ip in (*K["ip_bersama"], *K["daftar_putih"], "8.8.8.8", "bukan-ip"):
            self.assertTrue(tolak_manual(ip, K), ip)

    def test_batas_blokir_otomatis(self):
        self.cek(BLOKIR, "tinggi", "172.30.0.66", K["maks_blokir_otomatis"] - 1)
        self.cek(TANYA, "tinggi", "172.30.0.66", K["maks_blokir_otomatis"])


if __name__ == "__main__":
    unittest.main()
