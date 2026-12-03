# DePatch — 1-click installer & launcher for Windows (PowerShell 5.1 & 7+)
# Usage: irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = "Ivan0967pro/DePatch"
$Arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
$Asset = "DePatch_Windows_$Arch.exe"

# Сохраняем файл в реальную папку "Загрузки" (учитывает перенос папки пользователем)
$DownloadsDir = $null
try {
    $regVal = (Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name "{374DE290-123F-4565-9164-39C4925E467B}" -ErrorAction Stop)."{374DE290-123F-4565-9164-39C4925E467B}"
    if ($regVal) { $DownloadsDir = [Environment]::ExpandEnvironmentVariables($regVal) }
} catch {}
if (-not $DownloadsDir) {
    $DownloadsDir = Join-Path ([Environment]::GetFolderPath("UserProfile")) "Downloads"
}

$StateDir = Join-Path ([Environment]::GetFolderPath("UserProfile")) ".depatch"
$TagFile = Join-Path $StateDir "installed_release.txt"
$ExePath = Join-Path $DownloadsDir $Asset
$TmpPath = "$ExePath.tmp"
$DownloadUrl = "https://github.com/$Repo/releases/latest/download/$Asset"
$ApiUrl = "https://api.github.com/repos/$Repo/releases/latest"

Write-Host ""
Write-Host "  ============================================" -ForegroundColor Cyan
Write-Host "    DePatch - запуск в 1 клик (Windows $Arch)" -ForegroundColor White
Write-Host "  ============================================" -ForegroundColor Cyan
Write-Host ""

try {
    New-Item -ItemType Directory -Force -Path $DownloadsDir | Out-Null
    New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

    $HasLocal = (Test-Path $ExePath) -and ((Get-Item $ExePath).Length -ge 1048576)
    $LocalTag = ""
    if (Test-Path $TagFile) {
        $LocalTag = (Get-Content -Path $TagFile -Raw -ErrorAction SilentlyContinue).Trim()
    }

    # Быстрая проверка актуального тега релиза (не блокирует запуск при оффлайне)
    $LatestTag = ""
    try {
        $rel = Invoke-RestMethod -Uri $ApiUrl -Headers @{ "User-Agent" = "DePatch-Installer" } -TimeoutSec 4 -ErrorAction Stop
        if ($rel -and $rel.tag_name) {
            $LatestTag = [string]$rel.tag_name
        }
    } catch {}

    $NeedDownload = $true
    if ($HasLocal) {
        if (-not $LatestTag -or ($LocalTag -and $LocalTag -eq $LatestTag)) {
            $NeedDownload = $false
        }
    }

    if (-not $NeedDownload) {
        $verHint = if ($LocalTag) { " ($LocalTag)" } else { "" }
        Write-Host "[+] DePatch уже скачан${verHint}: $ExePath" -ForegroundColor Green
        Write-Host "[*] Открываю меню DePatch..." -ForegroundColor Cyan
        Start-Process -FilePath $ExePath -WorkingDirectory $DownloadsDir
        return
    }

    if ($HasLocal -and $LatestTag) {
        Write-Host "[*] Найдено обновление $LatestTag — обновляю $Asset в папке Загрузки..." -ForegroundColor Cyan
    } else {
        Write-Host "[*] Скачивание $Asset в папку Загрузки..." -ForegroundColor Cyan
    }

    Invoke-WebRequest -Uri $DownloadUrl -OutFile $TmpPath -UseBasicParsing

    if (-not (Test-Path $TmpPath) -or (Get-Item $TmpPath).Length -lt 1048576) {
        throw "Скачанный файл повреждён или неполный."
    }

    # Останавливаем уже запущенные копии DePatch перед заменой файла
    Get-Process | Where-Object { $_.ProcessName -like "DePatch*" } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400

    Move-Item -Path $TmpPath -Destination $ExePath -Force
    Unblock-File -Path $ExePath -ErrorAction SilentlyContinue

    # Синхронизируем старую копию в LocalAppData\DePatch, если она осталась от прошлых версий
    $LegacyExe = Join-Path (Join-Path $env:LOCALAPPDATA "DePatch") $Asset
    if ((Test-Path $LegacyExe) -and ($LegacyExe -ne $ExePath)) {
        try {
            Copy-Item -Path $ExePath -Destination $LegacyExe -Force -ErrorAction Stop
            Unblock-File -Path $LegacyExe -ErrorAction SilentlyContinue
        } catch {}
    }

    if ($LatestTag) {
        [System.IO.File]::WriteAllText($TagFile, $LatestTag, [System.Text.UTF8Encoding]::new($false))
    }

    # Создаём или обновляем ярлык на рабочем столе (включая иконку)
    try {
        $WshShell = New-Object -ComObject WScript.Shell
        $Desktop = [Environment]::GetFolderPath("Desktop")
        $Shortcut = $WshShell.CreateShortcut((Join-Path $Desktop "DePatch.lnk"))
        $Shortcut.TargetPath = $ExePath
        $Shortcut.WorkingDirectory = $DownloadsDir
        $Shortcut.IconLocation = "$ExePath,0"
        $Shortcut.Description = "DePatch — Google Antigravity"
        $Shortcut.Save()
        Write-Host "[+] Ярлык на рабочем столе обновлён: DePatch.lnk" -ForegroundColor Green
    } catch {
        Write-Host "[i] Ярлык не создан (некритично): $_" -ForegroundColor Yellow
    }

    Write-Host "[+] Сохранено в Загрузки: $ExePath" -ForegroundColor Green
    Write-Host "[*] Открываю меню DePatch..." -ForegroundColor Cyan
    Start-Process -FilePath $ExePath -WorkingDirectory $DownloadsDir
} catch {
    if (Test-Path $TmpPath) {
        Remove-Item -Path $TmpPath -Force -ErrorAction SilentlyContinue
    }
    Write-Host "[!] Ошибка установки DePatch: $_" -ForegroundColor Red
    Write-Host "[i] Проверьте интернет/VPN или скачайте вручную: https://github.com/$Repo/releases/latest" -ForegroundColor Yellow
    throw
}
