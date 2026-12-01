<#
.SYNOPSIS
    Build dnskit-setup.exe: the frozen dnskit CLI (PyInstaller, onedir) in an Inno Setup
    installer. CI (installer.yml) and developers run the same script.

.DESCRIPTION
    Run it from any folder in a fresh virtual environment (it installs into the active
    Python):

        py -3.13 -m venv $env:TEMP\dnskit-build
        & $env:TEMP\dnskit-build\Scripts\Activate.ps1
        packaging\windows\build.ps1 -Iscc "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"

    1. installs the hash-locked .github/requirements/installer.txt, then dnskit itself
       without dependencies (so everything bundled is a locked version);
    2. freezes dnskit with dnskit.spec into build\dist\dnskit, and writes
       build\THIRD-PARTY-NOTICES.txt for what it bundled;
    3. checks the frozen dnskit.exe reports the right version;
    4. runs Inno Setup with the version from pyproject.toml.

    The installer ends up in packaging\windows\Output\dnskit-setup.exe.
#>
param(
    # ISCC.exe, Inno Setup's command-line compiler.
    [Parameter(Mandatory)] [string] $Iscc
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true  # a failing python/pip/ISCC stops the script

$here = $PSScriptRoot
$root = (Resolve-Path "$here\..\..").Path
$build = Join-Path $here 'build'

$version = python -c "import tomllib; print(tomllib.load(open(r'$root\pyproject.toml', 'rb'))['project']['version'])"
$numbers = @([regex]::Matches($version, '\d+') | Select-Object -First 3 | ForEach-Object { $_.Value })
while ($numbers.Count -lt 4) { $numbers += '0' }
$fileVersion = $numbers -join '.'
Write-Host "Building dnskit $version (file version $fileVersion)"

python -m pip install --require-hashes -r "$root\.github\requirements\installer.txt"
python -m pip install --no-deps --no-build-isolation $root

Remove-Item -Recurse -Force $build, "$here\Output" -ErrorAction SilentlyContinue

# The spec also writes build\THIRD-PARTY-NOTICES.txt (scripts/third_party_notices.py).
python -m PyInstaller --noconfirm --clean `
    --distpath "$build\dist" --workpath "$build\work" "$here\dnskit.spec"

$frozen = & "$build\dist\dnskit\dnskit.exe" --version
if ($frozen -ne "dnskit $version") {
    throw "The frozen dnskit.exe reports '$frozen', expected 'dnskit $version'"
}

& $Iscc /Q "/DAppVersion=$version" "/DAppFileVersion=$fileVersion" "$here\dnskit.iss"
Get-Item "$here\Output\dnskit-setup.exe" | Format-Table Name, Length
