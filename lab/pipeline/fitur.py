"""Fitur per IP sumber dan jendela waktu.

Semua fitur dihitung dari catatan flow biasa (waktu, port, paket, byte, durasi, flag TCP) supaya
bisa dihitung juga dari dataset publik. IP tidak ikut menjadi fitur.
Dua jendela dipakai: pendek untuk serangan cepat, panjang untuk serangan lambat.
"""
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from statistics import fmean, pstdev

JENDELA = (60, 600)  # detik
NAMA_DASAR = ("n_koneksi", "n_port", "rasio_port_unik", "rasio_tanpa_data", "rasio_reset", "rerata_paket",
              "rerata_byte", "rerata_durasi", "rerata_jeda", "variasi_jeda", "rasio_ssh", "rasio_web")
NAMA_FITUR = [f"{n}_{j}s" for j in JENDELA for n in NAMA_DASAR]


@dataclass(frozen=True, slots=True)
class Flow:
    tercatat: float  # saat Suricata menulis flow; inilah saat pipeline boleh mengetahuinya
    mulai: float
    ip: str
    port: int
    port_sumber: int  # hanya untuk mencocokkan label, bukan fitur
    paket: int
    byte: int
    durasi: float
    ada_data: bool
    reset: bool


def detik(teks: str) -> float:
    return datetime.fromisoformat(teks).timestamp()


def baca_flow(e: dict, server: str) -> Flow | None:
    """Ubah satu kejadian EVE menjadi Flow. Selain flow TCP menuju server diabaikan."""
    if e.get("event_type") != "flow" or e.get("proto") != "TCP" or e.get("dest_ip") != server:
        return None
    f, t = e["flow"], e.get("tcp", {})
    if t.get("tcp_flags", "00") == "00":  # koneksi sudah berjalan sebelum Suricata menyala, datanya tidak utuh
        return None
    mulai = detik(f["start"])
    return Flow(detik(e["timestamp"]), mulai, e["src_ip"], e["dest_port"], e["src_port"],
                f["pkts_toserver"] + f["pkts_toclient"], f["bytes_toserver"] + f["bytes_toclient"],
                max(0.0, detik(f["end"]) - mulai), bool(t.get("psh")), bool(t.get("rst")))


def hitung(flow: list[Flow]) -> list[float]:
    n = len(flow)
    if not n:
        return [0.0] * len(NAMA_DASAR)
    mulai = sorted(f.mulai for f in flow)
    jeda = [b - a for a, b in zip(mulai, mulai[1:])]
    rata_jeda = fmean(jeda) if jeda else 0.0
    n_port = len({f.port for f in flow})
    return [float(n), float(n_port), n_port / n,
            sum(not f.ada_data for f in flow) / n, sum(f.reset for f in flow) / n,
            fmean(f.paket for f in flow), fmean(f.byte for f in flow), fmean(f.durasi for f in flow),
            rata_jeda, pstdev(jeda) / rata_jeda if rata_jeda else 0.0,
            sum(f.port == 22 for f in flow) / n, sum(f.port == 80 for f in flow) / n]


class Penghitung:
    """Menyimpan flow terbaru tiap IP. Kode yang sama dipakai langsung maupun saat membuat dataset."""

    def __init__(self):
        self.per_ip: dict[str, deque[Flow]] = defaultdict(deque)

    def tambah(self, f: Flow) -> None:
        self.per_ip[f.ip].append(f)

    def ambil(self, waktu: float) -> list[tuple[str, dict[str, float], list[Flow]]]:
        """Fitur setiap IP yang punya flow baru dalam jendela pendek, beserta flow di jendela panjangnya."""
        hasil = []
        for ip in list(self.per_ip):
            antrean = self.per_ip[ip]
            while antrean and antrean[0].tercatat <= waktu - JENDELA[-1]:
                antrean.popleft()
            if not antrean:
                del self.per_ip[ip]
                continue
            nilai, pendek = [], []
            for j in JENDELA:
                isi = [f for f in antrean if waktu - j < f.tercatat <= waktu]
                if j == JENDELA[0]:
                    pendek = isi
                nilai += hitung(isi)
            if pendek:
                hasil.append((ip, dict(zip(NAMA_FITUR, (round(v, 6) for v in nilai))), isi))
        return hasil
