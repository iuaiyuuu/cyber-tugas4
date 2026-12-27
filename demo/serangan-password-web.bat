@echo off
title Serangan password web
cd /d "%~dp0..\lab"
echo Menebak password portal web 150 kali dari IP penyerang 172.30.0.67.
echo.
docker compose exec -T respons python - 172.30.0.67 < ..\demo\tunggu.py
docker compose exec -T penyerang2 python -m klien.serangan brute_web --jumlah 150
if errorlevel 1 (
  echo.
  echo Serangan gagal. Pastikan lab sudah menyala lewat nyalakan-lab.bat.
  echo Kalau muncul "timed out", IP-nya keburu diblokir. Cek dulu http://127.0.0.1:8090.
) else (
  echo.
  echo Selesai. Lihat http://127.0.0.1:8090, hasilnya muncul dalam sekitar 10 detik.
)
if not defined TANPA_JEDA pause
