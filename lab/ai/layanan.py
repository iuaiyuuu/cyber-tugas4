"""Layanan AI. POST /nilai menerima daftar {ip_samaran, fitur}; IP asli tidak dikirim ke sini."""
import time

from fastapi import FastAPI
from pydantic import BaseModel, Field, field_validator

from ai.penilai import FITUR_MODEL, Penilai

penilai = Penilai()
app = FastAPI(title="Penilai ancaman lab")


class Baris(BaseModel):
    ip_samaran: str = Field(max_length=64)
    fitur: dict[str, float]

    @field_validator("fitur")
    @classmethod
    def lengkap(cls, v):
        if kurang := [f for f in FITUR_MODEL if f not in v]:
            raise ValueError(f"fitur kurang: {kurang}")
        return v


@app.get("/sehat")
def sehat():
    return {"model": penilai.info["dilatih"]}


@app.post("/nilai")
def nilai(baris: list[Baris]):
    mulai = time.perf_counter()
    hasil = penilai.nilai([b.fitur for b in baris]) if baris else []
    return {"ms": round((time.perf_counter() - mulai) * 1000, 2),
            "hasil": [{"ip_samaran": b.ip_samaran, **h} for b, h in zip(baris, hasil)]}
