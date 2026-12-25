"""Mengambil gambar halaman analis dan dashboard Wazuh dari lab yang sedang menyala.

Contoh: python ambil_web.py analis 06-respons-wazuh/02-meja-analis.png
Akun yang dipakai adalah akun bawaan Wazuh untuk lab ini saja.
"""
import sys

from playwright.sync_api import sync_playwright

HALAMAN = {
    "analis": "http://127.0.0.1:8090/",
    "wazuh": "https://127.0.0.1:8443/app/threat-hunting#/overview/?tab=general&tabView=events&_a=(filters:!(),query:(language:kuery,query:'rule.groups:ai_ancaman'))&_g=(filters:!(),time:(from:now-1h,to:now))",
    "mitre": "https://127.0.0.1:8443/app/mitre-attack#/overview/?tab=mitre&tabView=dashboard&_g=(filters:!(),time:(from:now-1h,to:now))",
}
nama, keluar = sys.argv[1:3]
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome")
    h = b.new_page(viewport={"width": 1440, "height": 900}, ignore_https_errors=True)
    if nama != "analis":
        h.goto("https://127.0.0.1:8443/app/login", timeout=60000)
        h.get_by_placeholder("Username").fill("admin")
        h.get_by_placeholder("Password").fill("SecretPassword")
        h.keyboard.press("Enter")
        h.wait_for_url(lambda u: "/login" not in u, timeout=60000)
        h.wait_for_timeout(6000)
    h.goto(HALAMAN[nama], timeout=60000)
    h.wait_for_timeout(500 if nama == "analis" else 14000)
    h.screenshot(path=keluar)
    b.close()
print("tersimpan:", keluar)
