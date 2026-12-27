@echo off
title Nyalakan lab
cd /d "%~dp0..\lab"
docker info >nul 2>&1
if errorlevel 1 (
  echo Docker belum siap. Buka Docker Desktop, tunggu sampai statusnya "Engine running", lalu jalankan file ini lagi.
  goto selesai
)
curl -s -o nul -m 3 http://127.0.0.1:11434/api/tags
if errorlevel 1 (
  echo Menyalakan Ollama...
  if exist "%LOCALAPPDATA%\Programs\Ollama\ollama app.exe" start "" "%LOCALAPPDATA%\Programs\Ollama\ollama app.exe"
)
echo Menyalakan semua kontainer lab...
docker compose up -d
if errorlevel 1 (
  echo Lab gagal menyala. Baca pesan di atas.
  goto selesai
)
echo Menunggu Wazuh siap, biasanya sekitar 1 menit...
set /a n=0
:tunggu
curl -sk -f -o nul -m 3 https://127.0.0.1:8443/app/login
if not errorlevel 1 goto siap
set /a n+=1
if %n% geq 40 (
  echo Wazuh belum siap. Tunggu sebentar, lalu buka https://127.0.0.1:8443 sendiri.
  goto siap
)
ping -n 4 127.0.0.1 >nul
goto tunggu
:siap
echo Memanggil Granite supaya jawaban pertamanya tidak lambat...
curl -s -f -o nul -m 60 http://127.0.0.1:11434/api/generate -d "{\"model\":\"granite4.2:3b\",\"keep_alive\":\"60m\"}"
if errorlevel 1 echo Granite belum menjawab. Buka aplikasi Ollama, lalu jalankan file ini lagi.
start "" http://127.0.0.1:8090
echo.
echo Lab siap.
echo   Meja analis : http://127.0.0.1:8090
echo   Wazuh       : https://127.0.0.1:8443  (admin / SecretPassword)
:selesai
if not defined TANPA_JEDA pause
