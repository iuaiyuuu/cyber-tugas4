@echo off
title Kosongkan dashboard
cd /d "%~dp0..\lab"
docker compose exec -T respons true >nul 2>&1
if errorlevel 1 (
  echo Lab belum menyala. Jalankan nyalakan-lab.bat dulu.
  goto selesai
)
echo Reset demo: melepas blokir, mengosongkan dashboard 8090 dan alert Wazuh 24 jam terakhir.
echo Data lama tidak hilang, tersimpan sebagai arsip di lab\data\respons.
echo Menunggu 1 menit supaya sisa serangan lama tidak terhitung lagi...
docker compose exec -T respons python -m respons.kosongkan tandai
ping -n 66 127.0.0.1 >nul
docker compose stop respons
docker compose run --rm --no-deps -T -v "%cd%\rahasia\sertifikat\root-ca.pem:/run/root-ca.pem:ro" respons python -m respons.kosongkan
if errorlevel 1 (
  docker compose start respons
  echo Gagal mengosongkan riwayat. Baca pesan di atas.
  goto selesai
)
>data\respons\blokir.json echo {}
docker compose start respons
curl -s -f -o nul --retry 30 --retry-delay 1 --retry-all-errors http://127.0.0.1:8090/sehat
if errorlevel 1 (echo Gagal menyalakan dashboard lagi.) else (echo Selesai. Refresh halaman 8090 dan Wazuh, lalu serangan bisa dijalankan.)
:selesai
if not defined TANPA_JEDA pause
