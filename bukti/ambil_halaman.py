"""Memotret berkas HTML lokal: python ambil_halaman.py ../lab/laporan/x.html 08-laporan/x.png"""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

asal, keluar = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
keluar.parent.mkdir(parents=True, exist_ok=True)
with sync_playwright() as p:
    b = p.chromium.launch(channel="chrome")
    h = b.new_page(viewport={"width": 860, "height": 600}, device_scale_factor=1.5)
    h.goto(asal.as_uri())
    h.screenshot(path=keluar, full_page=True)
    if len(sys.argv) > 3:
        h.pdf(path=sys.argv[3], format="A4", print_background=True, margin={"top": "10mm", "bottom": "10mm"})
    b.close()
print("tersimpan:", keluar)
