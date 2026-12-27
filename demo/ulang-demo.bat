@echo off
title Ulang demo
cd /d "%~dp0..\lab"
echo Melepas semua blokir dan mengosongkan antrean. Riwayat tetap tersimpan.
echo Menunggu 1 menit supaya sisa serangan lama tidak terhitung lagi...
docker compose exec -T respons python -m respons.kosongkan tandai
ping -n 66 127.0.0.1 >nul
docker compose stop respons
>data\respons\blokir.json echo {}
docker compose start respons
curl -s -f -o nul --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:8090/sehat
if errorlevel 1 (echo Gagal. Pastikan Docker Desktop menyala.) else (echo Selesai. Serangan bisa dijalankan lagi.)
if not defined TANPA_JEDA pause
