"""Aturan respons bertahap. Fungsi murni supaya mudah diuji; AI dan LLM tidak punya wewenang di sini."""
import ipaddress

CATAT, TANYA, BLOKIR = "catat", "tanya_analis", "blokir_sementara"


def ip_sah(ip: str, kebijakan: dict) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(kebijakan["jaringan"])
    except ValueError:
        return False


def putuskan(tingkat: str, ip: str, kebijakan: dict, blokir_otomatis_terakhir: int) -> tuple[str, str]:
    if not ip_sah(ip, kebijakan):
        return CATAT, "alamat di luar jaringan lab"
    if ip in kebijakan["daftar_putih"]:
        return CATAT, "ada di daftar putih"
    if tingkat == "sedang":
        return TANYA, "AI belum yakin"
    if tingkat != "tinggi":
        return CATAT, "skor rendah"
    if ip in kebijakan["ip_bersama"]:
        return TANYA, "IP dipakai banyak orang, tidak boleh diblokir otomatis"
    if blokir_otomatis_terakhir >= kebijakan["maks_blokir_otomatis"]:
        return TANYA, "batas blokir otomatis tercapai"
    return BLOKIR, "AI yakin dan IP bukan milik bersama"
