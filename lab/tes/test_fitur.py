import unittest

from pipeline.dataset import buat
from pipeline.fitur import NAMA_FITUR, Flow, Penghitung, baca_flow

SERVER = "172.30.0.10"


def flow(t, port=80, sumber=40000, ip="a", data=True):
    return Flow(t, t, ip, port, sumber, 10, 1000, 0.5, data, not data)


def eve(**ubah):
    e = {"event_type": "flow", "proto": "TCP", "src_ip": "a", "dest_ip": SERVER, "src_port": 1, "dest_port": 22,
         "timestamp": "2026-01-01T00:00:03.000000+0000", "tcp": {"tcp_flags": "1b", "psh": True},
         "flow": {"start": "2026-01-01T00:00:00.000000+0000", "end": "2026-01-01T00:00:02.000000+0000",
                  "pkts_toserver": 3, "pkts_toclient": 2, "bytes_toserver": 300, "bytes_toclient": 200}}
    return {**e, **ubah}


class TesFitur(unittest.TestCase):
    def test_baca_flow(self):
        f = baca_flow(eve(), SERVER)
        self.assertEqual((f.port, f.paket, f.byte, f.durasi, f.ada_data, f.reset), (22, 5, 500, 2.0, True, False))

    def test_flow_lain_diabaikan(self):
        for ubah in ({"event_type": "http"}, {"proto": "UDP"}, {"dest_ip": "x"}, {"tcp": {"tcp_flags": "00"}}):
            self.assertIsNone(baca_flow(eve(**ubah), SERVER))

    def test_serangan_lambat_terlihat_di_jendela_panjang(self):
        h = Penghitung()
        for i in range(30):
            h.tambah(flow(i * 20, port=i, data=False))
        (_, fitur, _), = h.ambil(585)
        self.assertEqual((fitur["n_port_60s"], fitur["n_port_600s"]), (3, 30))
        self.assertEqual(list(fitur), NAMA_FITUR)

    def test_flow_masa_depan_tidak_dihitung(self):
        h = Penghitung()
        h.tambah(flow(10))
        h.tambah(flow(99))
        self.assertEqual(h.ambil(20)[0][1]["n_koneksi_600s"], 1)

    def test_ip_lama_dibuang(self):
        h = Penghitung()
        h.tambah(flow(0))
        self.assertEqual(h.ambil(601), [])
        self.assertFalse(h.per_ip)

    def test_label_pada_ip_bersama(self):
        s = [{"jenis": "brute_web", "laju": "cepat", "ip": "a", "mulai": 0, "selesai": 10, "port_sumber": [50000]}]
        baris = buat([flow(1), flow(2, sumber=50000), flow(3, ip="b", sumber=50000)], s)
        self.assertEqual({b["ip"]: (b["label"], b["n_flow_serangan"]) for b in baris},
                         {"a": ("brute_web", 1), "b": ("normal", 0)})


if __name__ == "__main__":
    unittest.main()
