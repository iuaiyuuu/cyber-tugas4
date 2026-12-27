@echo off
title Serangan port scan
cd /d "%~dp0..\lab"
echo Memeriksa 1000 port server dari IP penyerang 172.30.0.68.
echo.
docker compose exec -T respons python - 172.30.0.68 < ..\demo\tunggu.py
docker compose exec -T penyerang3 python -m klien.serangan port_scan --jumlah 1000
if errorlevel 1 (
  echo.
  echo Serangan gagal. Pastikan lab sudah menyala lewat nyalakan-lab.bat.
  echo Kalau muncul "timed out", IP-nya keburu diblokir. Cek dulu http://127.0.0.1:8090.
) else (
  echo.
  echo Selesai. Lihat http://127.0.0.1:8090, hasilnya muncul dalam sekitar 10 detik.
)
if not defined TANPA_JEDA pause
