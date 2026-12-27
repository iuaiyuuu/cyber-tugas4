@echo off
title Matikan lab
cd /d "%~dp0..\lab"
docker compose stop
echo Lab mati. Data tetap tersimpan.
if not defined TANPA_JEDA pause
