"""Layanan respons: menerima alert Wazuh, memblokir sementara, bertanya ke Granite, atau menunggu analis.

Kasus abu-abu masuk antrean dulu, lalu dinilai Granite. Kalau Granite tidak bisa dihubungi, kasus tetap di antrean.

Halaman analis hanya dibuka di 127.0.0.1. Semua keputusan dicatat di data/respons/audit.jsonl.
"""
import hmac
import json
import os
import queue
import re
import secrets
import threading
import time
from collections import deque
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from llm import laporan, penasihat
from respons.kasus import ekor as baca_ekor, susun
from respons.keputusan import BLOKIR, CATAT, TANYA, ip_sah, putuskan, tolak_manual

DATA = Path("/data/respons")
DATA.mkdir(parents=True, exist_ok=True)
KEBIJAKAN = json.loads((Path(__file__).parent / "kebijakan.json").read_text(encoding="utf-8"))
TOKEN = Path(os.environ["BERKAS_TOKEN"]).read_text().strip()
TOKEN_HALAMAN = secrets.token_urlsafe(24)  # menolak formulir yang dikirim dari situs lain
LAPORAN = laporan.LAB / "laporan"
NAMA_LAPORAN = re.compile(r"harian-\d{4}-\d\d-\d\d|bulanan-demo")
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


def cek_token(token: str) -> None:
    if not hmac.compare_digest(token.encode(), TOKEN_HALAMAN.encode()):
        raise HTTPException(403, "Muat ulang halaman ini.")


@app.post("/putuskan")
def keputusan_analis(ip: str = Form(), aksi: Literal["setuju", "tolak", "lepas", "blokir"] = Form(), token: str = Form()):
    cek_token(token)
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
        elif aksi == "blokir":
            if larangan := tolak_manual(ip, KEBIJAKAN):
                raise HTTPException(400, larangan)
            if ip in blokir:
                raise HTTPException(409, "IP ini sudah diblokir.")
            data = antrean.pop(ip, None)
            pasang_blokir(ip, kini)
            catat(ip=ip, tindakan=BLOKIR, oleh="analis", alasan="Diblokir manual dari meja analis", jenis=data["jenis"] if data else "manual",
                  **({"skor": data["skor"]} if data else {}))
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
    return {"ok": True}


def ekor(berkas: Path, bita: int) -> list[dict]:
    """Baris JSON terakhir. Baris yang terpotong atau baru setengah ditulis dilewati."""
    if not berkas.exists():
        return []
    with berkas.open("rb") as f:
        f.seek(max(0, berkas.stat().st_size - bita))
        baris = f.read().decode("utf-8", "ignore").splitlines()
    hasil = []
    for b in baris:
        try:
            hasil.append(json.loads(b))
        except ValueError:
            pass
    return [b for b in hasil if isinstance(b, dict)]


def detik(b: dict) -> float:
    return datetime.fromisoformat(b["waktu"]).timestamp()


KOLOM_RIWAYAT = ("waktu", "ip", "tindakan", "oleh", "alasan", "skor", "jenis", "mitre", "fakta", "jawaban_model", "diubah_pagar")


@app.get("/detail")
def detail_ip(ip: str, sampai: datetime, skor: float | None = None):
    """Skor beserta alasan SHAP dan log layanan satu IP, dalam 10 menit sebelum waktu yang diminta."""
    if not ip_sah(ip, KEBIJAKAN) or sampai.tzinfo is None:
        raise HTTPException(400, "Permintaan tidak dikenal")
    t = sampai.timestamp()
    nilai = [b for b in baca_ekor(DATA.parent / "olahan/skor.jsonl") if b["ip"] == ip and t - 600 < detik(b) <= t]
    cocok = [b for b in nilai if skor is not None and abs(b["skor"] - skor) < 1e-4] or nilai
    log = [{**b, "layanan": nama} for nama, berkas in (("Web", "portal"), ("SSH", "ssh"))
           for b in baca_ekor(DATA.parent / f"layanan/{berkas}.jsonl") if b.get("ip") == ip and t - 600 < detik(b) <= t]
    log.sort(key=detik)
    return {"skor": {k: cocok[-1][k] for k in ("waktu", "skor", "jenis", "mitre", "alasan")} if cocok else None,
            "jumlah_log": len(log), "log": log[:-13:-1]}


@app.get("/data")
def data_halaman():
    kini = time.time()
    with kunci:
        rapikan(kini)
        tunggu = [{"ip": ip, **{k: d.get(k) for k in ("skor", "jenis", "mitre", "alasan", "llm")}} for ip, d in antrean.items()]
        aktif = [{"ip": ip, "sisa": int(s - kini)} for ip, s in blokir.items()]
    audit = ekor(DATA / "audit.jsonl", 1 << 20)
    hari = datetime.now(laporan.WIB).date()
    kini_hari = [b for b in audit if datetime.fromisoformat(b["waktu"]).astimezone(laporan.WIB).date() == hari]
    puncak: dict[str, dict] = {}
    skor = ekor(DATA.parent / "olahan/skor.jsonl", 1 << 17)
    for b in skor:
        if detik(b) >= kini - 60 and b["skor"] >= puncak.get(b["ip"], {"skor": -1})["skor"]:
            puncak[b["ip"]] = {k: b[k] for k in ("waktu", "ip", "skor", "jenis", "mitre", "alasan")}
    return {"waktu": datetime.now(timezone.utc).isoformat(), "tanggal": str(hari), "umur_data": round(kini - detik(skor[-1])) if skor else None,
            "bersama": KEBIJAKAN["ip_bersama"], "kebal": KEBIJAKAN["daftar_putih"], "antrean": tunggu, "blokir": aktif,
            "hari_ini": {"alert": sum(b["oleh"] == "sistem" and b["tindakan"] in (TANYA, BLOKIR) for b in kini_hari),
                         "granite": sum(b["oleh"] == "granite" for b in kini_hari)},
            "skor": sorted(puncak.values(), key=lambda b: -b["skor"]),
            "riwayat": [{k: b[k] for k in KOLOM_RIWAYAT if k in b} for b in reversed(kini_hari)],
            "laporan": sorted((f.stem for f in LAPORAN.glob("*.html") if NAMA_LAPORAN.fullmatch(f.stem)), reverse=True)}


@app.post("/laporan")
def buat_laporan(jenis: Literal["harian", "bulanan"] = Form(), tanggal: date = Form(), token: str = Form()):
    cek_token(token)
    if jenis == "harian" and tanggal > datetime.now(laporan.WIB).date():
        raise HTTPException(400, "Tanggalnya belum lewat.")
    return {"nama": (laporan.harian(tanggal) if jenis == "harian" else laporan.bulanan_demo()).stem}


@app.get("/laporan/{nama}")
def buka_laporan(nama: str):
    berkas = LAPORAN / f"{nama}.html"
    if not NAMA_LAPORAN.fullmatch(nama) or not berkas.is_file():
        raise HTTPException(404, "Laporan tidak ada")
    return HTMLResponse(berkas.read_text(encoding="utf-8"), headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})


@app.get("/", response_class=HTMLResponse)
def halaman():
    sekali = secrets.token_urlsafe(12)
    isi = (Path(__file__).parent / "meja.html").read_text(encoding="utf-8").replace("@TOKEN@", TOKEN_HALAMAN).replace("@NONCE@", sekali)
    return HTMLResponse(isi, headers={"Cache-Control": "no-store", "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{sekali}'; "
                                      "style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"})
