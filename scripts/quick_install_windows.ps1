# DePatch - 1-click installer & launcher for Windows (PowerShell 5.1 & 7+)
# Usage: irm https://raw.githubusercontent.com/Ivan0967pro/DePatch/main/scripts/quick_install_windows.ps1 | iex
# Note: Pure 7-bit ASCII source (no UTF-8 BOM) so both `irm | iex` and `powershell -File` work cleanly on all locales.

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function _Tr([string]$Escaped) {
    return [regex]::Unescape($Escaped)
}

$Repo = "Ivan0967pro/DePatch"
$IsArm64 = ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") -or ($env:PROCESSOR_ARCHITEW6432 -eq "ARM64")
$Arch = if ($IsArm64) { "arm64" } else { "x64" }
$Asset = "DePatch_Windows_$Arch.exe"

# Standard per-user install location on Windows: %LOCALAPPDATA%\DePatch
$LocalAppData = $env:LOCALAPPDATA
if (-not $LocalAppData) {
    $LocalAppData = [Environment]::GetFolderPath("LocalApplicationData")
}
$InstallDir = Join-Path $LocalAppData "DePatch"
$StateDir = Join-Path ([Environment]::GetFolderPath("UserProfile")) ".depatch"
$TagFile = Join-Path $StateDir "installed_release.txt"
$StopSignal = Join-Path $StateDir "guard.stop"
$ExePath = Join-Path $InstallDir $Asset
$TmpPath = "$ExePath.tmp.$PID"
$ApiUrl = "https://api.github.com/repos/$Repo/releases/latest"

function Get-ExpectedSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$SumsUrl,
        [Parameter(Mandatory = $true)][string]$AssetName
    )
    try {
        $resp = Invoke-WebRequest -Uri $SumsUrl -Headers @{ "User-Agent" = "DePatch-Installer" } -TimeoutSec 10 -UseBasicParsing -ErrorAction Stop
        $content = [string]$resp.Content
        if (-not $content -and $resp.RawContentStream) {
            $sr = New-Object System.IO.StreamReader($resp.RawContentStream, [System.Text.Encoding]::UTF8)
            $content = $sr.ReadToEnd()
        }
        $want = $AssetName.ToLowerInvariant()
        foreach ($rawLine in ($content -split "`r?`n")) {
            $line = $rawLine.Trim()
            if (-not $line) { continue }
            $parts = $line -split "\s+"
            if ($parts.Count -ge 2) {
                $digest = $parts[0].Trim().ToLowerInvariant()
                $fname = $parts[$parts.Count - 1].TrimStart('*').Trim().ToLowerInvariant()
                if ($fname -eq $want -and $digest.Length -eq 64 -and $digest -match '^[0-9a-f]{64}$') {
                    return $digest
                }
            }
        }
    } catch {}
    return ""
}

function Ensure-DesktopEntry {
    param(
        [Parameter(Mandatory = $true)][string]$TargetExe,
        [Parameter(Mandatory = $true)][string]$WorkDir
    )
    $DesktopDir = [Environment]::GetFolderPath("Desktop")
    if (-not $DesktopDir -or -not (Test-Path -LiteralPath $DesktopDir)) {
        $DesktopDir = Join-Path ([Environment]::GetFolderPath("UserProfile")) "Desktop"
    }

    $DescText = _Tr 'DePatch \u2014 Google Antigravity'
    $ShortcutOk = $false
    try {
        $WshShell = New-Object -ComObject WScript.Shell
        if ($DesktopDir -and (Test-Path -LiteralPath $DesktopDir)) {
            $DesktopLnk = Join-Path $DesktopDir "DePatch.lnk"
            $Shortcut = $WshShell.CreateShortcut($DesktopLnk)
            $Shortcut.TargetPath = $TargetExe
            $Shortcut.WorkingDirectory = $WorkDir
            $Shortcut.IconLocation = "$TargetExe,0"
            $Shortcut.Description = $DescText
            $Shortcut.Save()
            if (Test-Path -LiteralPath $DesktopLnk) {
                $ShortcutOk = $true
                Write-Host ((_Tr '[+] \u042f\u0440\u043b\u044b\u043a \u043d\u0430 \u0440\u0430\u0431\u043e\u0447\u0435\u043c \u0441\u0442\u043e\u043b\u0435 \u0433\u043e\u0442\u043e\u0432: ') + $DesktopLnk) -ForegroundColor Green
                foreach ($staleDeskExe in @(
                    (Join-Path $DesktopDir "DePatch.exe"),
                    (Join-Path $DesktopDir (Split-Path -Leaf $TargetExe))
                )) {
                    if ((Test-Path -LiteralPath $staleDeskExe) -and ($staleDeskExe -ine $TargetExe)) {
                        Remove-Item -LiteralPath $staleDeskExe -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }

        $ProgramsDir = [Environment]::GetFolderPath("Programs")
        if ($ProgramsDir -and (Test-Path -LiteralPath $ProgramsDir)) {
            $StartLnk = Join-Path $ProgramsDir "DePatch.lnk"
            $ScStart = $WshShell.CreateShortcut($StartLnk)
            $ScStart.TargetPath = $TargetExe
            $ScStart.WorkingDirectory = $WorkDir
            $ScStart.IconLocation = "$TargetExe,0"
            $ScStart.Description = $DescText
            $ScStart.Save()
        }
    } catch {
        Write-Host ((_Tr '[i] \u041d\u0435 \u0443\u0434\u0430\u043b\u043e\u0441\u044c \u043e\u0431\u043d\u043e\u0432\u0438\u0442\u044c \u044f\u0440\u043b\u044b\u043a DePatch.lnk: ') + $_) -ForegroundColor Yellow
        if (-not $ShortcutOk -and $DesktopDir -and (Test-Path -LiteralPath $DesktopDir)) {
            try {
                $FallbackExe = Join-Path $DesktopDir "DePatch.exe"
                Copy-Item -LiteralPath $TargetExe -Destination $FallbackExe -Force
                Write-Host ((_Tr '[+] \u0424\u0430\u0439\u043b \u043d\u0430 \u0440\u0430\u0431\u043e\u0447\u0435\u043c \u0441\u0442\u043e\u043b\u0435 \u0433\u043e\u0442\u043e\u0432: ') + $FallbackExe) -ForegroundColor Green
            } catch {}
        }
    }
}

Write-Host ""
Write-Host "  ============================================" -ForegroundColor Cyan
Write-Host ((_Tr '    DePatch \u2014 \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043a\u0430 \u0438 \u0437\u0430\u043f\u0443\u0441\u043a (Windows ') + "$Arch)") -ForegroundColor White
Write-Host "  ============================================" -ForegroundColor Cyan
Write-Host ""

try {
    if (-not (Test-Path -LiteralPath $InstallDir)) {
        [System.IO.Directory]::CreateDirectory($InstallDir) | Out-Null
    }
    if (-not (Test-Path -LiteralPath $StateDir)) {
        [System.IO.Directory]::CreateDirectory($StateDir) | Out-Null
    }

    $HasLocal = (Test-Path -LiteralPath $ExePath) -and ((Get-Item -LiteralPath $ExePath).Length -ge 1048576)
    $LocalTag = ""
    if (Test-Path -LiteralPath $TagFile) {
        $rawTag = [System.IO.File]::ReadAllText($TagFile, [System.Text.Encoding]::UTF8)
        if ($rawTag) { $LocalTag = $rawTag.Trim() }
    }

    # Non-blocking latest release lookup (works offline if already installed)
    $LatestTag = ""
    $DownloadUrl = "https://github.com/$Repo/releases/latest/download/$Asset"
    $SumsUrl = "https://github.com/$Repo/releases/latest/download/SHA256SUMS.txt"
    try {
        $rel = Invoke-RestMethod -Uri $ApiUrl -Headers @{ "User-Agent" = "DePatch-Installer" } -TimeoutSec 5 -UseBasicParsing -ErrorAction Stop
        if ($rel -and $rel.tag_name) {
            $LatestTag = ([string]$rel.tag_name).Trim()
            $DownloadUrl = "https://github.com/$Repo/releases/download/$LatestTag/$Asset"
            $SumsUrl = "https://github.com/$Repo/releases/download/$LatestTag/SHA256SUMS.txt"
            if ($rel.assets) {
                foreach ($a in $rel.assets) {
                    if ($a.name -eq $Asset -and $a.browser_download_url) {
                        $DownloadUrl = [string]$a.browser_download_url
                    } elseif ($a.name -ieq "SHA256SUMS.txt" -and $a.browser_download_url) {
                        $SumsUrl = [string]$a.browser_download_url
                    }
                }
            }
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
        Write-Host ((_Tr '[+] DePatch \u0443\u0436\u0435 \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043b\u0435\u043d') + "${verHint}: $ExePath") -ForegroundColor Green
        Ensure-DesktopEntry -TargetExe $ExePath -WorkDir $InstallDir
        Write-Host (_Tr '[*] \u041e\u0442\u043a\u0440\u044b\u0432\u0430\u044e \u043c\u0435\u043d\u044e DePatch...') -ForegroundColor Cyan
        $env:PYINSTALLER_RESET_ENVIRONMENT = "1"
        Start-Process -FilePath $ExePath -WorkingDirectory $InstallDir
        return
    }

    if ($HasLocal -and $LatestTag) {
        Write-Host ((_Tr '[*] \u041d\u0430\u0439\u0434\u0435\u043d\u043e \u043e\u0431\u043d\u043e\u0432\u043b\u0435\u043d\u0438\u0435 ') + $LatestTag + (_Tr ' \u2014 \u043e\u0431\u043d\u043e\u0432\u043b\u044f\u044e ') + $Asset + (_Tr ' \u0432 ') + "$InstallDir...") -ForegroundColor Cyan
    } else {
        Write-Host ((_Tr '[*] \u0421\u043a\u0430\u0447\u0438\u0432\u0430\u043d\u0438\u0435 ') + $Asset + (_Tr ' \u0432 ') + "$InstallDir...") -ForegroundColor Cyan
    }

    Invoke-WebRequest -Uri $DownloadUrl -Headers @{ "User-Agent" = "DePatch-Installer" } -OutFile $TmpPath -UseBasicParsing -TimeoutSec 120

    if (-not (Test-Path -LiteralPath $TmpPath) -or (Get-Item -LiteralPath $TmpPath).Length -lt 1048576) {
        throw (_Tr '\u0421\u043a\u0430\u0447\u0430\u043d\u043d\u044b\u0439 \u0444\u0430\u0439\u043b \u043f\u043e\u0432\u0440\u0435\u0436\u0434\u0451\u043d \u0438\u043b\u0438 \u043d\u0435\u043f\u043e\u043b\u043d\u044b\u0439.')
    }

    $ExpectedSha = Get-ExpectedSha256 -SumsUrl $SumsUrl -AssetName $Asset
    if ($ExpectedSha) {
        $ActualSha = (Get-FileHash -LiteralPath $TmpPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualSha -ne $ExpectedSha) {
            throw ((_Tr '\u041a\u043e\u043d\u0442\u0440\u043e\u043b\u044c\u043d\u0430\u044f \u0441\u0443\u043c\u043c\u0430 SHA-256 \u043d\u0435 \u0441\u043e\u0432\u043f\u0430\u0434\u0430\u0435\u0442 (\u043e\u0436\u0438\u0434\u0430\u043b\u043e\u0441\u044c ') + $ExpectedSha + (_Tr ', \u043f\u043e\u043b\u0443\u0447\u0435\u043d\u043e ') + "$ActualSha).")
        }
        Write-Host (_Tr '[+] \u041a\u043e\u043d\u0442\u0440\u043e\u043b\u044c\u043d\u0430\u044f \u0441\u0443\u043c\u043c\u0430 SHA-256 \u043f\u0440\u043e\u0432\u0435\u0440\u0435\u043d\u0430.') -ForegroundColor Green
    }

    # Signal running Update Guard via IPC stop file, then replace executable (with NTFS rename-aside fallback)
    try {
        [System.IO.File]::WriteAllText($StopSignal, [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds(), [System.Text.UTF8Encoding]::new($false))
    } catch {}
    Start-Sleep -Milliseconds 450

    Get-Process | Where-Object {
        $_.ProcessName -like "DePatch*"
    } | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 250

    try {
        Move-Item -LiteralPath $TmpPath -Destination $ExePath -Force -ErrorAction Stop
    } catch {
        if (Test-Path -LiteralPath $ExePath) {
            $StaleOld = Join-Path ([System.IO.Path]::GetTempPath()) ("DePatch_old_" + $PID + "_" + [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() + ".exe")
            try {
                [System.IO.File]::Move($ExePath, $StaleOld)
            } catch {
                $StaleOld = "$ExePath.sync_old.$PID"
                [System.IO.File]::Move($ExePath, $StaleOld)
            }
            Move-Item -LiteralPath $TmpPath -Destination $ExePath -Force -ErrorAction Stop
            Remove-Item -LiteralPath $StaleOld -Force -ErrorAction SilentlyContinue
        } else {
            throw
        }
    }
    Unblock-File -LiteralPath $ExePath -ErrorAction SilentlyContinue

    if ($LatestTag) {
        [System.IO.File]::WriteAllText($TagFile, $LatestTag, [System.Text.UTF8Encoding]::new($false))
    }

    Ensure-DesktopEntry -TargetExe $ExePath -WorkDir $InstallDir

    Write-Host ((_Tr '[+] \u0423\u0441\u0442\u0430\u043d\u043e\u0432\u043b\u0435\u043d\u043e: ') + $ExePath) -ForegroundColor Green
    Write-Host (_Tr '[*] \u041e\u0442\u043a\u0440\u044b\u0432\u0430\u044e \u043c\u0435\u043d\u044e DePatch...') -ForegroundColor Cyan
    $env:PYINSTALLER_RESET_ENVIRONMENT = "1"
    Start-Process -FilePath $ExePath -WorkingDirectory $InstallDir
} catch {
    if (Test-Path -LiteralPath $TmpPath) {
        Remove-Item -LiteralPath $TmpPath -Force -ErrorAction SilentlyContinue
    }
    Write-Host ((_Tr '[!] \u041e\u0448\u0438\u0431\u043a\u0430 \u0443\u0441\u0442\u0430\u043d\u043e\u0432\u043a\u0438 DePatch: ') + $_) -ForegroundColor Red
    Write-Host ((_Tr '[i] \u041f\u0440\u043e\u0432\u0435\u0440\u044c\u0442\u0435 \u0438\u043d\u0442\u0435\u0440\u043d\u0435\u0442/VPN \u0438\u043b\u0438 \u0441\u043a\u0430\u0447\u0430\u0439\u0442\u0435 \u0432\u0440\u0443\u0447\u043d\u0443\u044e: ') + "https://github.com/$Repo/releases/latest") -ForegroundColor Yellow
    throw
}
