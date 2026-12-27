@echo off
title Hasil uji prompt injection
cd /d "%~dp0..\lab"
type hasil\injeksi.txt
echo.
if not defined TANPA_JEDA pause
