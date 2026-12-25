"""Portal akademik tiruan. Bukan salinan sistem kampus mana pun."""
import hmac
import json

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse

from layanan.log_json import catat

AKUN = json.load(open("/app/akun_fiktif.json", encoding="utf-8"))["portal"]
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def halaman(judul: str, isi: str) -> str:
    return f"<!doctype html><title>{judul}</title><h1>{judul}</h1><p>{isi}</p>" + "<!-- isi -->" * 40


@app.middleware("http")
async def log_akses(request: Request, call_next):
    respons = await call_next(request)
    catat("portal.jsonl", jenis="akses", ip=request.client.host, metode=request.method,
          jalur=request.url.path, status=respons.status_code,
          user_agent=request.headers.get("user-agent", ""))
    return respons


@app.get("/", response_class=HTMLResponse)
def beranda():
    return halaman("Portal Akademik Tiruan", "Lingkungan lab, data fiktif.")


@app.get("/jadwal", response_class=HTMLResponse)
def jadwal():
    return halaman("Jadwal Kuliah", "Cyber Security, Senin 08.00. " * 30)


@app.get("/krs", response_class=HTMLResponse)
def krs():
    return halaman("Pengisian KRS", "Pilih mata kuliah semester ini. " * 60)


@app.post("/login", response_class=HTMLResponse)
def login(request: Request, username: str = Form(""), password: str = Form("")):
    berhasil = hmac.compare_digest(AKUN.get(username, "\0").encode(), password.encode())
    catat("portal.jsonl", jenis="login", ip=request.client.host, username=username, berhasil=berhasil,
          user_agent=request.headers.get("user-agent", ""))
    return HTMLResponse(halaman("Login", "Berhasil" if berhasil else "Gagal"), 200 if berhasil else 401)
