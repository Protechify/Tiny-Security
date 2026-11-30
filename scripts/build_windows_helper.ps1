$ErrorActionPreference = 'Stop'

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

$Python = Join-Path $ProjectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $Python)) {
    throw 'Python environment not found. Create it and install helpers/build-requirements.txt first.'
}

& $Python -c "import tkinter; tkinter.Tcl()"
if ($LASTEXITCODE -ne 0) {
    throw 'This Python installation cannot initialize Tcl/Tk. Repair or reinstall Python with Tcl/Tk support, then rerun this build.'
}

New-Item -ItemType Directory -Force -Path (Join-Path $ProjectRoot 'helpers\releases') | Out-Null
& $Python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name TinyMagiqSecurityCheck `
    --distpath (Join-Path $ProjectRoot 'helpers\releases') `
    --workpath (Join-Path $ProjectRoot 'helpers\build') `
    --specpath (Join-Path $ProjectRoot 'helpers\build') `
    --paths $ProjectRoot `
    --hidden-import keyring.backends.Windows `
    --collect-all keyring `
    --copy-metadata keyring `
    (Join-Path $ProjectRoot 'helpers\windows\main.py')

if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }
Write-Host "Built $(Join-Path $ProjectRoot 'helpers\releases\TinyMagiqSecurityCheck.exe')"
