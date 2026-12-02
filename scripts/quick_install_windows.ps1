# DePatch — 1-click installer for Windows (PowerShell)
# Usage: irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex

$ErrorActionPreference = "Stop"
$Repo = "Ivan0967pro/DePatch"
$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
$Asset = "DePatch_Windows_$Arch.exe"
$InstallDir = Join-Path $env:LOCALAPPDATA "DePatch"
$ExePath = Join-Path $InstallDir $Asset
$DownloadUrl = "https://github.com/$Repo/releases/latest/download/$Asset"

Write-Host ""
Write-Host "  ============================================" -ForegroundColor Cyan
Write-Host "    DePatch — установка в 1 клик (Windows $Arch)" -ForegroundColor White
Write-Host "  ============================================" -ForegroundColor Cyan
Write-Host ""

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

Write-Host "[*] Скачивание $Asset ..." -ForegroundColor Cyan
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -Uri $DownloadUrl -OutFile $ExePath -UseBasicParsing

# Create Desktop shortcut
try {
    $WshShell = New-Object -ComObject WScript.Shell
    $Desktop = [Environment]::GetFolderPath("Desktop")
    $Shortcut = $WshShell.CreateShortcut((Join-Path $Desktop "DePatch.lnk"))
    $Shortcut.TargetPath = $ExePath
    $Shortcut.WorkingDirectory = $InstallDir
    $Shortcut.Description = "DePatch — Google Antigravity & Gemini Unlock"
    $Shortcut.Save()
    Write-Host "[+] Ярлык создан на рабочем столе: DePatch.lnk" -ForegroundColor Green
} catch {
    Write-Host "[i] Ярлык не создан (некритично): $_" -ForegroundColor Yellow
}

Write-Host "[+] Установлено в: $ExePath" -ForegroundColor Green
Write-Host "[*] Запускаю DePatch (откроется веб-интерфейс в браузере)..." -ForegroundColor Cyan
Start-Process -FilePath $ExePath
