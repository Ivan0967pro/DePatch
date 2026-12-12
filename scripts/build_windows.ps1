param(
    [ValidateSet("auto", "x64", "arm64")]
    [string]$Arch = "auto",
    [switch]$OneDir
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$SrcDir = Join-Path $RootDir "source"
$VenvDir = Join-Path $SrcDir ".venv-build"
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"

if ($Arch -eq "auto") {
    $isArm64 = ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") -or ($env:PROCESSOR_ARCHITEW6432 -eq "ARM64")
    if ($isArm64) { $Arch = "arm64" } else { $Arch = "x64" }
}

$OutputName = "DePatch_Windows_$Arch"

Write-Host "[*] Building $OutputName.exe from $SrcDir ..."

function Resolve-BuildPython {
    foreach ($cand in @("py", "python", "python3")) {
        $cmd = Get-Command $cand -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        if ($cand -eq "py") {
            & py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) { return @("py", "-3") }
        } else {
            & $cmd.Source -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
            if ($LASTEXITCODE -eq 0) { return @($cmd.Source) }
        }
    }
    throw "Python 3.10+ not found in PATH."
}

if (-not (Test-Path -LiteralPath $VenvPy)) {
    $sysPy = @(Resolve-BuildPython)
    if ($sysPy.Count -gt 1) {
        & $sysPy[0] $sysPy[1] -m venv $VenvDir
    } else {
        & $sysPy[0] -m venv $VenvDir
    }
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $VenvPy)) {
        throw "Failed to create build virtualenv at $VenvDir."
    }
}

& $VenvPy -m pip install --upgrade pip | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "pip upgrade failed with exit code $LASTEXITCODE."
}
& $VenvPy -m pip install -r (Join-Path $SrcDir "requirements-build.txt")
if ($LASTEXITCODE -ne 0) {
    throw "pip install requirements-build.txt failed with exit code $LASTEXITCODE."
}

$ModeFlag = if ($OneDir) { "--onedir" } else { "--onefile" }
$OutDir = Join-Path $SrcDir "dist\$OutputName"
$OutFile = if ($OneDir) { Join-Path $OutDir "$OutputName.exe" } else { Join-Path $SrcDir "dist\$OutputName.exe" }
if ($OneDir -and (Test-Path -LiteralPath $OutDir)) {
    Remove-Item -LiteralPath $OutDir -Recurse -Force -ErrorAction SilentlyContinue
}
if (-not $OneDir -and (Test-Path -LiteralPath $OutFile)) {
    Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
}

Push-Location -LiteralPath $SrcDir
try {
    & $VenvPy -m PyInstaller `
        $ModeFlag `
        --windowed `
        --icon=icon.ico `
        --add-data "icon.ico;." `
        --add-data "patcher/flow/extension;patcher/flow/extension" `
        --name=$OutputName `
        --noupx `
        --clean `
        --hidden-import=tkinter `
        --hidden-import=packaging `
        --hidden-import=packaging.version `
        --hidden-import=packaging.specifiers `
        --hidden-import=packaging.requirements `
        --hidden-import=patcher.gui.app `
        --hidden-import=patcher.core.engine `
        --hidden-import=patcher.core.guard `
        --hidden-import=patcher.core.diagnostics `
        --hidden-import=patcher.core.uninstall `
        --hidden-import=patcher.core.cleanup `
        --hidden-import=patcher.utils.binary `
        --collect-submodules=patcher `
        --collect-submodules=packaging `
        --version-file=version.txt `
        main.py
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller exited with code $LASTEXITCODE."
    }
} finally {
    Pop-Location
}

if (-not (Test-Path -LiteralPath $OutFile)) {
    throw "Build failed: $OutFile not found."
}

$Hash = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText("$OutFile.sha256", "$Hash  $OutputName.exe`n", [System.Text.Encoding]::ASCII)

Write-Host "[+] Built: $OutFile"
Write-Host "[+] SHA-256: $Hash"
