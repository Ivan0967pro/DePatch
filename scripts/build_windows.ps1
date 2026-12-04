param(
    [ValidateSet("auto", "x64", "arm64")]
    [string]$Arch = "auto"
)

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
$SrcDir = Join-Path $RootDir "source"
$VenvDir = Join-Path $SrcDir ".venv-build"
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"

if ($Arch -eq "auto") {
    $procArch = $env:PROCESSOR_ARCHITECTURE
    if ($procArch -eq "ARM64") { $Arch = "arm64" } else { $Arch = "x64" }
}

$OutputName = "DePatch_Windows_$Arch"

Write-Host "[*] Building $OutputName.exe from $SrcDir ..."

if (-not (Test-Path $VenvPy)) {
    python -m venv $VenvDir
}

& $VenvPy -m pip install --upgrade pip | Out-Null
& $VenvPy -m pip install -r (Join-Path $SrcDir "requirements-build.txt")

Push-Location $SrcDir
try {
    & $VenvPy -m PyInstaller `
        --onefile `
        --windowed `
        --uac-admin `
        --icon=icon.ico `
        --add-data "icon.ico;." `
        --name=$OutputName `
        --noupx `
        --clean `
        --hidden-import=tkinter `
        --hidden-import=patcher.gui.app `
        --hidden-import=patcher.core.engine `
        --hidden-import=patcher.core.guard `
        --hidden-import=patcher.core.diagnostics `
        --hidden-import=patcher.core.uninstall `
        --hidden-import=patcher.core.cleanup `
        --hidden-import=patcher.utils.binary `
        --version-file=version.txt `
        main.py
} finally {
    Pop-Location
}

$OutFile = Join-Path $SrcDir "dist\$OutputName.exe"
if (-not (Test-Path $OutFile)) {
    throw "Build failed: $OutFile not found."
}

$Hash = (Get-FileHash $OutFile -Algorithm SHA256).Hash.ToLower()
"$Hash  $OutputName.exe" | Out-File -FilePath "$OutFile.sha256" -Encoding ascii -NoNewline

Write-Host "[+] Built: $OutFile"
Write-Host "[+] SHA-256: $Hash"
