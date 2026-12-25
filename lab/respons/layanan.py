"""Layanan respons: menerima alert Wazuh, memblokir sementara, bertanya ke Granite, atau menunggu analis.

Kasus abu-abu masuk antrean dulu, lalu dinilai Granite. Kalau Granite tidak bisa dihubungi, kasus tetap di antrean.

Halaman analis hanya dibuka di 127.0.0.1. Semua keputusan dicatat di data/respons/audit.jsonl.
"""
import hmac
import html
import json
import os
import queue
import secrets
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

from llm import penasihat
from respons.kasus import susun
from respons.keputusan import BLOKIR, CATAT, TANYA, ip_sah, putuskan

DATA = Path("/data/respons")
DATA.mkdir(parents=True, exist_ok=True)
KEBIJAKAN = json.loads((Path(__file__).parent / "kebijakan.json").read_text(encoding="utf-8"))
TOKEN = Path(os.environ["BERKAS_TOKEN"]).read_text().strip()
TOKEN_HALAMAN = secrets.token_urlsafe(24)  # menolak formulir yang dikirim dari situs lain
HOST = {"127.0.0.1:8090", "localhost:8090", "respons:8090"}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
kunci = threading.Lock()
antrean: dict[str, dict] = {}
abaikan: dict[str, float] = {}
otomatis: deque[float] = deque()
ditutup: dict[str, float] = {}  # ditutup Granite: skor tinggi pada IP biasa tetap diproses
pekerjaan: queue.Queue = queue.Queue()
if os.environ.get("OLLAMA"):
    penasihat.ALAMAT = os.environ["OLLAMA"] + "/api/chat"
BERKAS_BLOKIR = DATA / "blokir.json"
blokir: dict[str, float] = json.loads(BERKAS_BLOKIR.read_text()) if BERKAS_BLOKIR.exists() else {}


class Alert(BaseModel):
    ip: str = Field(max_length=45)
    tingkat: Literal["sedang", "tinggi"]
    jenis: Literal["port_scan", "brute_web", "brute_ssh"]
    skor: float
    waktu: datetime
    waktu_wazuh: str = Field(max_length=40)
    aturan: str = Field(max_length=12)
    mitre: list[str] = []
    alasan_ringkas: str = Field("", max_length=300)


def catat(**isi) -> None:
    with (DATA / "audit.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps({"waktu": datetime.now(timezone.utc).isoformat(), **isi}, ensure_ascii=False) + "\n")


def simpan() -> None:
    sementara = BERKAS_BLOKIR.with_suffix(".tmp")
    sementara.write_text(json.dumps(blokir))
    sementara.replace(BERKAS_BLOKIR)


def rapikan(kini: float) -> None:
    for ip in [i for i, sampai in blokir.items() if sampai <= kini]:
        sampai = blokir.pop(ip)
        # jendela fitur masih memuat trafik lama, jadi jangan langsung diblokir lagi
        abaikan[ip] = max(abaikan.get(ip, 0), sampai + KEBIJAKAN["masa_tenang_detik"])
        simpan()
        catat(ip=ip, tindakan="blokir_berakhir", oleh="sistem")
    while otomatis and otomatis[0] <= kini - KEBIJAKAN["jendela_batas_detik"]:
        otomatis.popleft()


def pasang_blokir(ip: str, kini: float) -> None:
    blokir[ip] = kini + KEBIJAKAN["durasi_blokir_detik"]
    simpan()


@app.middleware("http")
async def cek_host(request: Request, call_next):
    if request.headers.get("host") not in HOST:
        return HTMLResponse("Host tidak dikenal", 403)
    return await call_next(request)


@app.get("/sehat")
def sehat():
    return {"ok": True}


@app.post("/alert")
def alert(a: Alert, x_token: str = Header("")):
    if not hmac.compare_digest(x_token.encode(), TOKEN.encode()):
        raise HTTPException(401, "Token salah")
    kini = time.time()
    with kunci:
        rapikan(kini)
        if a.ip in blokir or abaikan.get(a.ip, 0) > kini:
            return {"tindakan": "sudah_ditangani"}
        bersama = a.ip in KEBIJAKAN["ip_bersama"]
        if ditutup.get(a.ip, 0) > kini and (a.tingkat == "sedang" or bersama):
            return {"tindakan": "sudah_ditutup_llm"}
        tindakan, alasan = putuskan(a.tingkat, a.ip, KEBIJAKAN, len(otomatis))
        if tindakan == TANYA and a.ip in antrean:
            lama = antrean[a.ip]
            lama["jumlah"] += 1
            if a.skor > lama["skor"]:
                lama.update(skor=a.skor, jenis=a.jenis, mitre=a.mitre, penjelasan=a.alasan_ringkas, alasan=alasan)
            return {"tindakan": "sudah_di_antrean"}
        if tindakan == BLOKIR:
            pasang_blokir(a.ip, kini)
            otomatis.append(kini)
            antrean.pop(a.ip, None)
        elif tindakan == TANYA:
            antrean[a.ip] = {"skor": a.skor, "jenis": a.jenis, "mitre": a.mitre, "penjelasan": a.alasan_ringkas,
                             "alasan": alasan, "sejak": kini, "jumlah": 1}
            if os.environ.get("OLLAMA"):
                pekerjaan.put((a, bersama))
        elif tindakan == CATAT:
            abaikan[a.ip] = kini + KEBIJAKAN["masa_tenang_detik"]
        catat(ip=a.ip, tindakan=tindakan, alasan=alasan, oleh="sistem", skor=a.skor, jenis=a.jenis, mitre=a.mitre,
              aturan_wazuh=a.aturan, detik_sejak_skor=round(kini - a.waktu.timestamp(), 2))
    return {"tindakan": tindakan}


def nilai_llm(a: Alert, bersama: bool) -> None:
    kasus = susun(a.ip, a.jenis, a.skor, a.waktu, bersama)
    if not kasus:
        raise RuntimeError("fitur untuk IP ini tidak ditemukan")
    jawab = penasihat.tanya(kasus)
    akhir, diubah = penasihat.pagar(jawab["putusan"], kasus)
    kini = time.time()
    with kunci:
        rapikan(kini)
        if a.ip not in antrean:  # sudah diputuskan analis atau diblokir selagi Granite menilai
            return
        if akhir == penasihat.BLOKIR and len(otomatis) >= KEBIJAKAN["maks_blokir_otomatis"]:
            akhir, diubah = penasihat.MANUSIA, "batas blokir otomatis tercapai"
        if akhir == penasihat.BLOKIR:
            pasang_blokir(a.ip, kini)
            otomatis.append(kini)
            del antrean[a.ip]
        elif akhir == penasihat.TUTUP:
            ditutup[a.ip] = kini + KEBIJAKAN["jeda_setelah_ditolak_detik"]
            del antrean[a.ip]
        else:
            antrean[a.ip]["llm"] = jawab["alasan"]
        catat(ip=a.ip, tindakan={penasihat.BLOKIR: BLOKIR, penasihat.TUTUP: "ditutup", penasihat.MANUSIA: "diteruskan"}[akhir], oleh="granite",
              jawaban_model=jawab["putusan"], diubah_pagar=diubah, alasan=jawab["alasan"], fakta=penasihat.fakta(kasus), detik_model=round(jawab["detik"], 2))


def pekerja_llm() -> None:
    while True:
        a, bersama = pekerjaan.get()
        try:
            nilai_llm(a, bersama)
        except Exception as e:  # kasus tetap di antrean manusia
            catat(ip=a.ip, tindakan="granite_gagal", oleh="sistem", alasan=repr(e)[:200])


if os.environ.get("OLLAMA"):
    threading.Thread(target=pekerja_llm, daemon=True).start()


@app.post("/putuskan")
def keputusan_analis(ip: str = Form(), aksi: Literal["setuju", "tolak", "lepas"] = Form(), token: str = Form()):
    if not hmac.compare_digest(token.encode(), TOKEN_HALAMAN.encode()):
        raise HTTPException(403, "Muat ulang halaman")
    kini = time.time()
    with kunci:
        rapikan(kini)
        if aksi == "lepas":
            if ip not in blokir:
                raise HTTPException(404, "IP tidak sedang diblokir")
            del blokir[ip]
            simpan()
            abaikan[ip] = kini + KEBIJAKAN["jeda_setelah_ditolak_detik"]
            catat(ip=ip, tindakan="blokir_dilepas", oleh="analis")
        else:
            data = antrean.pop(ip, None)
            if not data or not ip_sah(ip, KEBIJAKAN):
                raise HTTPException(404, "Permintaan sudah tidak ada")
            if aksi == "setuju":
                pasang_blokir(ip, kini)
            else:
                abaikan[ip] = kini + KEBIJAKAN["jeda_setelah_ditolak_detik"]
            catat(ip=ip, tindakan=BLOKIR if aksi == "setuju" else "ditolak", oleh="analis", skor=data["skor"],
                  jenis=data["jenis"], detik_menunggu=round(kini - data["sejak"], 1))
    return RedirectResponse("/", 303)


GAYA = """body{font:16px/1.5 system-ui,sans-serif;max-width:960px;margin:32px auto;padding:0 20px;color:#1c2430;background:#f6f7f9}
h1{font-size:24px;margin:0}h2{font-size:18px;margin:32px 0 8px}p{margin:4px 0;color:#4b5666}
.k{background:#fff;border:1px solid #dde1e7;border-radius:8px;padding:14px 16px;margin:8px 0;display:flex;gap:16px;align-items:center;justify-content:space-between}
.k>:last-child{white-space:nowrap}b.i{font-size:17px}form{display:inline}button{font:inherit;padding:8px 14px;border-radius:6px;border:1px solid #b9c1cc;background:#fff;cursor:pointer}
button.m{background:#a4262c;border-color:#a4262c;color:#fff}button:focus-visible{outline:3px solid #2b6cb0;outline-offset:2px}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dde1e7}td,th{text-align:left;padding:7px 10px;border-top:1px solid #edf0f3;font-size:14px}"""
NAMA = {CATAT: "Dicatat", TANYA: "Menunggu analis", BLOKIR: "Diblokir sementara", "ditolak": "Ditolak",
        "blokir_dilepas": "Blokir dilepas", "blokir_berakhir": "Blokir berakhir",
        "ditutup": "Alert ditutup", "diteruskan": "Diteruskan ke manusia", "granite_gagal": "Granite tidak menjawab"}


@app.get("/", response_class=HTMLResponse)
def halaman():
    e = lambda t: html.escape(str(t))
    kini = time.time()

    def tombol(ip, aksi, teks, kelas=""):
        return (f'<form method="post" action="/putuskan"><input type="hidden" name="token" value="{TOKEN_HALAMAN}">'
                f'<input type="hidden" name="ip" value="{e(ip)}"><button class="{kelas}" name="aksi" value="{aksi}">{teks}</button></form>')

    with kunci:
        rapikan(kini)
        tanya = "".join(f'<div class="k"><div><b class="i">{e(ip)}</b> &nbsp;skor {d["skor"]:.2f}, {e(d["jenis"])} {e(", ".join(d["mitre"]))}'
                        f'<p>{e(d["alasan"])}. {e(d["penjelasan"])}</p>{"<p><b>Granite:</b> " + e(d["llm"]) + "</p>" if d.get("llm") else ""}</div><div>{tombol(ip, "setuju", "Blokir", "m")} {tombol(ip, "tolak", "Abaikan")}</div></div>'
                        for ip, d in antrean.items()) or "<p>Tidak ada.</p>"
        aktif = "".join(f'<div class="k"><div><b class="i">{e(ip)}</b> &nbsp;sisa {int(s - kini)} detik</div>{tombol(ip, "lepas", "Lepas sekarang")}</div>'
                        for ip, s in blokir.items()) or "<p>Tidak ada.</p>"
    audit = DATA / "audit.jsonl"
    baris = [json.loads(b) for b in audit.read_text(encoding="utf-8").splitlines()[-12:]] if audit.exists() else []
    riwayat = "".join(f"<tr><td>{e(b['waktu'][11:19])}</td><td>{e(b['ip'])}</td><td>{e(NAMA.get(b['tindakan'], b['tindakan']))}</td><td>{e(b['oleh'])}</td><td>{e(b.get('alasan', ''))}</td></tr>"
                      for b in reversed(baris))
    return f"""<!doctype html><html lang="id"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="refresh" content="5">
<title>Meja analis</title><style>{GAYA}</style><h1>Meja analis</h1><p>Lab kampus tiruan. Halaman diperbarui tiap 5 detik.</p>
<h2>Menunggu keputusan</h2>{tanya}<h2>Sedang diblokir</h2>{aktif}
<h2>Riwayat</h2><table><tr><th>Jam (UTC)</th><th>IP</th><th>Tindakan</th><th>Oleh</th><th>Alasan</th></tr>{riwayat}</table></html>"""
