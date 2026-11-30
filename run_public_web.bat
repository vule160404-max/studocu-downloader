@echo off
chcp 65001 >nul
title Studocu Vault - Chay Web + Public HTTPS Link (Cloudflare Tunnel)
cd /d "%~dp0"

echo ============================================================================
echo   STUDOCU VAULT - KHOI DONG WEB SERVER + LINK HTTPS PUBLIC TRUC TIEP
echo ============================================================================
echo.

:: 1. Tu dong tai cloudflared.exe neu chua co trong thu muc
if not exist "cloudflared.exe" (
    echo [1/3] Dang tai cong cu Cloudflare Tunnel mien phi (cloudflared.exe)...
    powershell -Command "Invoke-WebRequest -Uri 'https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe' -OutFile 'cloudflared.exe'"
)

:: 2. Khoi dong FastAPI Backend o cua so ngam
echo [2/3] Dang khoi dong Studocu Vault Server tai http://127.0.0.1:8000 ...
start "StudocuVaultBackend" /min cmd /c "python studocu_web_app.py"
timeout /t 4 /nobreak >nul

:: 3. Mo cong HTTPS Public ra Internet
echo [3/3] Dang tao duong dan Web HTTPS Public (Copy link https://....trycloudflare.com ben duoi):
echo ============================================================================
cloudflared.exe tunnel --url http://127.0.0.1:8000
pause
