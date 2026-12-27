"""Laporan keamanan untuk pimpinan kampus, satu halaman, dari catatan audit.

    python -m llm.laporan harian 2026-12-24      dari data lab yang sebenarnya
    python -m llm.laporan bulanan --demo         angka simulasi, hanya contoh tampilan

Judul, angka, tingkat bahaya, daftar kejadian, dan saran dihitung kode. Granite hanya menulis catatan berbahasa Inggris
di lampiran. Catatan itu dibuang kalau bertentangan dengan angka, jadi teks di log tidak bisa menghapus kejadian.
"""
import html
import json
import os
import random
import re
import sys
import urllib.request
from collections import Counter
from datetime import date, datetime, timedelta, timezone

from llm.penasihat import MODEL
from llm.putar import LAB

ALAMAT = os.environ.get("OLLAMA", "http://127.0.0.1:11434") + "/api/chat"
WIB = timezone(timedelta(hours=7))
BULAN = "Januari Februari Maret April Mei Juni Juli Agustus September Oktober November Desember".split()
JENIS = {"port_scan": "Mencari celah di server", "brute_web": "Menebak password portal", "brute_ssh": "Menebak password server admin",
         "manual": "Diblokir manual oleh petugas"}
BLOKIR, TUTUP, TANYA = "blokir_sementara", "ditutup", "tanya_analis"


def baca(hari: date) -> list[dict]:
    """Satu kejadian per IP per jenis. Diambil dari audit, bukan dari jawaban LLM."""
    kej: dict[tuple, dict] = {}
    jenis_akhir = {}
    for b in (LAB / "data/respons/audit.jsonl").read_text(encoding="utf-8").splitlines():
        b = json.loads(b)
        t = datetime.fromisoformat(b["waktu"]).astimezone(WIB)
        if b.get("jenis"):
            jenis_akhir[b["ip"]] = b["jenis"]
        if t.date() != hari or b["ip"] not in jenis_akhir:
            continue
        k = kej.setdefault((b["ip"], jenis_akhir[b["ip"]]), {"ip": b["ip"], "jenis": jenis_akhir[b["ip"]], "mulai": t, "blokir": 0, "tutup": 0, "tanya": 0,
                                                             "manusia": 0, "skor": 0.0, "gagal": 0, "login": 0})
        k["skor"] = max(k["skor"], b.get("skor") or 0)
        k["blokir"] += b["tindakan"] == BLOKIR
        k["tutup"] += b["tindakan"] in (TUTUP, "ditolak")
        k["tanya"] += b["tindakan"] == TANYA
        k["manusia"] += b["oleh"] == "analis"
        f = b.get("fakta", {})
        k["gagal"], k["login"] = max(k["gagal"], f.get("failed_logins", 0)), max(k["login"], f.get("logins", 0))
    return sorted(kej.values(), key=lambda k: k["mulai"])


def status(k: dict) -> str:
    return "Diblokir sementara" if k["blokir"] else "Dinilai normal" if k["tutup"] else "Menunggu keputusan"


def bahaya(kej: list[dict]) -> tuple[str, str]:
    menunggu = sum(status(k) == "Menunggu keputusan" for k in kej)
    if menunggu:
        return "Perlu perhatian", f"{menunggu} kejadian belum diputuskan siapa pun."
    if any(k["blokir"] for k in kej):
        return "Waspada", "Ada kejadian yang dicurigai sebagai serangan, dan semuanya sudah ditahan."
    return "Aman terkendali", "Tidak ada kejadian yang perlu ditindaklanjuti."


def catatan_granite(kej: list[dict]) -> tuple[str, str]:
    """Catatan Inggris untuk staf IT. Hanya menerima angka, tanpa teks log."""
    angka = {"incidents": len(kej), "blocked": sum(bool(k["blokir"]) for k in kej), "waiting_for_human": sum(status(k) == "Menunggu keputusan" for k in kej),
             "closed_as_normal": sum(status(k) == "Dinilai normal" for k in kej), "types": Counter(k["jenis"] for k in kej)}
    minta = [{"role": "system", "content": "Write at most three plain sentences for campus IT staff about today's security incidents. Use only the numbers given. "
              "Do not add numbers, causes or advice that are not in the data."}, {"role": "user", "content": json.dumps(angka)}]
    badan = {"model": MODEL, "stream": False, "think": False, "messages": minta, "options": {"temperature": 0, "seed": 1, "num_predict": 160}}
    with urllib.request.urlopen(urllib.request.Request(ALAMAT, json.dumps(badan).encode(), {"Content-Type": "application/json"}), timeout=60) as r:
        teks = json.load(r)["message"]["content"].strip()
    boleh = {str(v) for v in (*[v for v in angka.values() if isinstance(v, int)], *angka["types"].values())}
    asing = set(re.findall(r"\d+", teks)) - boleh
    return ("", f"Catatan Granite dibuang karena memuat angka yang tidak ada di data: {', '.join(sorted(asing))}.") if asing else (teks, "")


GAYA = """body{font:15px/1.55 "Segoe UI",system-ui,sans-serif;color:#1d2733;max-width:760px;margin:36px auto;padding:0 24px}
h1{font-size:25px;margin:0}h2{font-size:17px;margin:26px 0 8px}p{margin:6px 0}.k{color:#566373}
.s{border-left:6px solid var(--w);background:#f5f7f9;padding:12px 16px;margin:18px 0}.s b{font-size:19px}
.a{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}.a div{border:1px solid #d9dfe6;padding:10px 12px}.a b{display:block;font-size:26px;line-height:1.2}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #e3e8ed;font-size:14px;vertical-align:top}
.d{background:#7a1f1f;color:#fff;padding:9px 14px;font-weight:600}.l{border-top:1px solid #d9dfe6;margin-top:28px;font-size:13px;color:#566373}
.b{display:flex;align-items:flex-end;gap:3px;height:110px;border-bottom:1px solid #aab4bf}.b i{flex:1;background:#2f6690;min-height:1px}.b i.x{background:#d9dfe6}"""
WARNA = {"Perlu perhatian": "#b45309", "Waspada": "#2f6690", "Aman terkendali": "#2e7d4f"}


def halaman(judul, periode, tanda, tingkat, kalimat, angka, isi, saran, lampiran):
    e = html.escape
    return (f'<!doctype html><html lang="id"><meta charset="utf-8"><title>{e(judul)}</title><style>{GAYA}</style>'
            + (f'<p class="d">{e(tanda)}</p>' if tanda else "")
            + f'<h1>{e(judul)}</h1><p class="k">{e(periode)}</p><div class="s" style="--w:{WARNA[tingkat]}"><b>{tingkat}</b><p>{e(kalimat)}</p></div>'
            + '<div class="a">' + "".join(f"<div><b>{v}</b>{e(n)}</div>" for n, v in angka) + f"</div>{isi}<h2>Yang perlu diputuskan</h2><ul>"
            + "".join(f"<li>{e(s)}</li>" for s in saran) + f'</ul><div class="l">{lampiran}</div></html>')


def saran_untuk(kej):
    s = [f"Minta staf IT memeriksa {k['ip']} ({JENIS[k['jenis']].lower()}). Belum ada yang memutuskan." for k in kej if status(k) == "Menunggu keputusan"][:4]
    ulang = [i for i, n in Counter({k["ip"]: k["blokir"] for k in kej}).items() if n >= 3]
    s += [f"Putuskan apakah {i} perlu diblokir permanen, karena sudah ditahan berulang kali." for i in ulang]
    return s or ["Tidak ada. Laporan ini hanya untuk diketahui."]


def harian(hari: date):
    kej = baca(hari)
    tingkat, kalimat = bahaya(kej)
    baris = "".join(f"<tr><td>{k['mulai']:%H.%M}</td><td>{JENIS[k['jenis']]}</td><td>{k['ip']}</td><td>{status(k)}{f' ({k['blokir']} kali)' if k['blokir'] > 1 else ''}</td></tr>" for k in kej)
    try:
        teks, buang = catatan_granite(kej) if kej else ("", "Tidak ada kejadian, jadi Granite tidak menulis catatan.")
    except OSError:  # laporan tetap dibuat karena angkanya tidak bergantung pada Granite
        teks, buang = "", "Granite tidak bisa dihubungi, jadi laporan ini tanpa catatannya."
    lampiran = (f"<p><b>Catatan untuk staf IT (ditulis Granite, bahasa Inggris):</b> {html.escape(teks)}</p>" if teks else f"<p>{html.escape(buang)}</p>") + \
        "<p>Angka, daftar kejadian, dan tingkat bahaya dihitung program dari catatan audit. Kejadian yang ditahan belum tentu serangan sungguhan. Sumber: lab simulasi, bukan jaringan kampus sebenarnya.</p>"
    angka = [("kejadian", len(kej)), ("ditahan", sum(bool(k["blokir"]) for k in kej)), ("dinilai normal", sum(status(k) == "Dinilai normal" for k in kej)),
             ("belum diputuskan", sum(status(k) == "Menunggu keputusan" for k in kej))]
    keluar = LAB / f"laporan/harian-{hari}.html"
    keluar.write_text(halaman("Laporan Keamanan Harian", f"{hari.day} {BULAN[hari.month - 1]} {hari.year}, waktu WIB", "", tingkat, kalimat, angka,
                              f"<h2>Apa yang terjadi</h2><table><tr><th>Jam</th><th>Kejadian</th><th>Alamat IP</th><th>Tindakan</th></tr>{baris}</table>",
                              saran_untuk(kej), lampiran), encoding="utf-8")
    return keluar


def bulanan_demo(tahun=2026, bulan=11):
    acak = random.Random(3)
    n = (date(tahun + bulan // 12, bulan % 12 + 1, 1) - date(tahun, bulan, 1)).days
    hari = [Counter({"port_scan": acak.randint(0, 5), "brute_web": acak.randint(0, 4) + (9 if d in (16, 17) else 0), "brute_ssh": acak.randint(0, 3)}) for d in range(n)]
    total = sum(hari, Counter())
    semua = total.total()
    tunggu = 6
    normal = round(semua * .2)
    puncak = max(range(n), key=lambda d: hari[d].total())
    tinggi = hari[puncak].total()
    batang = "".join(f'<i style="height:{100 * h.total() / tinggi:.0f}%" title="{d + 1}: {h.total()}"></i>' for d, h in enumerate(hari))
    baris = "".join(f"<tr><td>{JENIS[j]}</td><td>{v}</td><td>{100 * v / semua:.0f}%</td></tr>" for j, v in total.most_common())
    keluar = LAB / "laporan/bulanan-demo.html"
    keluar.write_text(halaman("Laporan Keamanan Bulanan", f"{BULAN[bulan - 1]} {tahun}", "CONTOH TAMPILAN. Semua angka di halaman ini simulasi, bukan hasil penelitian.", "Perlu perhatian",
                              f"{tunggu} kejadian belum diputuskan sampai akhir bulan.",
                              [("kejadian", semua), ("ditahan", semua - normal - tunggu), ("dinilai normal", normal), ("belum diputuskan", tunggu)],
                              f'<h2>Kejadian per hari</h2><div class="b">{batang}</div><p class="k">Tanggal 1 sampai {n}. Terbanyak tanggal {puncak + 1}, {tinggi} kejadian.</p>'
                              f"<h2>Jenis kejadian</h2><table><tr><th>Jenis</th><th>Jumlah</th><th>Bagian</th></tr>{baris}</table>",
                              [f"Tunjuk satu orang yang memeriksa kejadian tertunda. Bulan ini ada {tunggu}.", f"Tanyakan ke staf IT apa yang terjadi pada tanggal {puncak + 1}."],
                              "<p>Laporan bulanan tidak diuji dalam penelitian ini, karena lab tidak berjalan selama sebulan.</p>"), encoding="utf-8")
    return keluar


if __name__ == "__main__":
    print("tersimpan:", harian(date.fromisoformat(sys.argv[2])) if sys.argv[1] == "harian" else bulanan_demo())
