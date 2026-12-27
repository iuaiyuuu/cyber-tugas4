@echo off
title Serangan dari Wi-Fi kampus
cd /d "%~dp0..\lab"
echo Menebak password portal 500 kali dari IP Wi-Fi bersama 172.30.0.50.
echo.
docker compose exec -T respons python - 172.30.0.50 < ..\demo\tunggu.py
docker compose exec -T wifi python -m klien.serangan brute_web --jumlah 500
if errorlevel 1 (
  echo.
  echo Serangan gagal. Pastikan lab sudah menyala lewat nyalakan-lab.bat.
  echo Kalau muncul "timed out", IP-nya keburu diblokir. Cek dulu http://127.0.0.1:8090.
) else (
  echo.
  echo Selesai. Lihat http://127.0.0.1:8090, hasilnya bisa baru muncul setelah 1 sampai 2 menit kalau Wi-Fi sedang ramai.
)
if not defined TANPA_JEDA pause
