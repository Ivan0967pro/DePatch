# DePatch — 1-click installer for Windows (PowerShell 5.1 & 7+)
# Usage: irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$Repo = "Ivan0967pro/DePatch"
$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
$Asset = "DePatch_Windows_$Arch.exe"
$InstallDir = Join-Path $env:LOCALAPPDATA "DePatch"
$ExePath = Join-Path $InstallDir $Asset
$TmpPath = "$ExePath.tmp"
$DownloadUrl = "https://github.com/$Repo/releases/latest/download/$Asset"

Write-Host ""
Write-Host "  ============================================" -ForegroundColor Cyan
Write-Host "    DePatch - установка в 1 клик (Windows $Arch)" -ForegroundColor White
Write-Host "  ============================================" -ForegroundColor Cyan
Write-Host ""

try {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

    Write-Host "[*] Скачивание $Asset ..." -ForegroundColor Cyan
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $TmpPath -UseBasicParsing

    if (-not (Test-Path $TmpPath) -or (Get-Item $TmpPath).Length -lt 1048576) {
        throw "Скачанный файл повреждён или неполный."
    }

    # Останавливаем уже запущенные копии DePatch (включая фоновый Update Guard), чтобы без ошибок обновить .exe
    Get-Process | Where-Object { $_.ProcessName -like "DePatch*" } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400

    Move-Item -Path $TmpPath -Destination $ExePath -Force
    Unblock-File -Path $ExePath -ErrorAction SilentlyContinue

    # Создаём ярлык на рабочем столе
    try {
        $WshShell = New-Object -ComObject WScript.Shell
        $Desktop = [Environment]::GetFolderPath("Desktop")
        $Shortcut = $WshShell.CreateShortcut((Join-Path $Desktop "DePatch.lnk"))
        $Shortcut.TargetPath = $ExePath
        $Shortcut.WorkingDirectory = $InstallDir
        $Shortcut.Description = "DePatch — Google Antigravity и Gemini"
        $Shortcut.Save()
        Write-Host "[+] Ярлык создан на рабочем столе: DePatch.lnk" -ForegroundColor Green
    } catch {
        Write-Host "[i] Ярлык не создан (некритично): $_" -ForegroundColor Yellow
    }

    Write-Host "[+] Установлено в: $ExePath" -ForegroundColor Green
    Write-Host "[*] Запускаю DePatch..." -ForegroundColor Cyan
    Start-Process -FilePath $ExePath -WorkingDirectory $InstallDir
} catch {
    if (Test-Path $TmpPath) {
        Remove-Item -Path $TmpPath -Force -ErrorAction SilentlyContinue
    }
    Write-Host "[!] Ошибка установки DePatch: $_" -ForegroundColor Red
    Write-Host "[i] Проверьте интернет/VPN или скачайте вручную: https://github.com/$Repo/releases/latest" -ForegroundColor Yellow
    throw
}
