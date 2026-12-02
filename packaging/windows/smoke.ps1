<#
.SYNOPSIS
    Smoke-test dnskit-setup.exe: install it silently, run dnskit, uninstall it, and check
    that nothing is left behind.

.DESCRIPTION
    CI (installer.yml) runs it on every build. It installs for the current user for real
    (into %LOCALAPPDATA%\Programs\dnskit, with the user's PATH changed), so on your own
    computer it replaces and then removes any dnskit you installed with the installer.

        packaging\windows\smoke.ps1 -Installer packaging\windows\Output\dnskit-setup.exe -Version 0.2.0
#>
param(
    [Parameter(Mandatory)] [string] $Installer,
    [Parameter(Mandatory)] [string] $Version,
    # Where to write Inno Setup's install log.
    [string] $Log = (Join-Path ([IO.Path]::GetTempPath()) 'dnskit-install.log')
)

$ErrorActionPreference = 'Stop'

$appId = '{4DA6EEBF-C691-4123-BA73-3AC928D33AAA}_is1'  # dnskit.iss AppId + Inno's _is1
$uninstallKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\$appId"
$dir = Join-Path $env:LOCALAPPDATA 'Programs\dnskit'

function Get-UserPath {
    # The raw value, as Windows stores it (REG_EXPAND_SZ), and its kind.
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')
    try {
        $value = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $kind = if ($null -ne $key.GetValue('Path')) { $key.GetValueKind('Path') } else { $null }
        [pscustomobject]@{ Value = $value; Kind = $kind }
    } finally { $key.Close() }
}

function Test-PathHas([string] $PathValue, [string] $Folder) {
    $want = $Folder.TrimEnd('\')
    return [bool]($PathValue -split ';' | Where-Object { $_.Trim().TrimEnd('\') -ieq $want })
}

function Assert([bool] $Condition, [string] $Message) {
    if (-not $Condition) { throw "FAILED: $Message" }
    Write-Host "ok: $Message"
}

# --- install -----------------------------------------------------------------------------
$before = Get-UserPath
$setup = Start-Process -FilePath $Installer -Wait -PassThru `
    -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$Log`""
Assert ($setup.ExitCode -eq 0) "setup exited with 0 (got $($setup.ExitCode); log: $Log)"
Assert (Test-Path "$dir\dnskit.exe") "dnskit.exe is in $dir"
Assert (Test-Path "$dir\LICENSE.txt") 'LICENSE.txt is installed'
Assert (Test-Path "$dir\THIRD-PARTY-NOTICES.txt") 'THIRD-PARTY-NOTICES.txt is installed'
Assert ((Get-ItemProperty $uninstallKey).DisplayIcon -ieq "$dir\dnskit.ico" -and (Test-Path "$dir\dnskit.ico")) `
    'Apps & features shows the installed dnskit.ico'
Assert ((Get-ItemProperty $uninstallKey).DisplayVersion -eq $Version) `
    "Apps & features lists dnskit $Version"

$after = Get-UserPath
Assert (Test-PathHas $after.Value $dir) 'the install folder is on the user PATH'
Assert ($after.Kind -eq 'ExpandString') 'the user PATH is still REG_EXPAND_SZ'

try {
    # A new terminal's PATH: the machine's, then the user's (expanded). Another dnskit (from
    # pipx, say) may come first; what matters is that this one is found at all.
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $env:Path = "$machine;$([Environment]::ExpandEnvironmentVariables($after.Value))"
    $exe = "$dir\dnskit.exe"
    $found = @(Get-Command dnskit -CommandType Application -All | ForEach-Object Source)
    Assert ($found -contains $exe) "a new terminal finds $exe"

    # --- run -----------------------------------------------------------------------------
    # The installed exe by its full path, so an earlier dnskit on PATH can't stand in for it.
    $reported = & $exe --version
    Assert ($LASTEXITCODE -eq 0 -and $reported -eq "dnskit $Version") "dnskit --version says '$reported'"

    $lookup = (& $exe lookup example.com --json) -join "`n"
    Assert ($LASTEXITCODE -eq 0) "dnskit lookup example.com --json exited with 0 (got $LASTEXITCODE)"
    $data = $lookup | ConvertFrom-Json
    Assert ($data.command -eq 'lookup' -and $data.dnskit_version -eq $Version) 'the lookup JSON is right'
    Assert (@($data.report.results).Count -ge 1) 'the lookup JSON has results'

    # DNSSEC validation needs cryptography (with OpenSSL), which PyInstaller has to bundle.
    $dnssec = (& $exe dnssec example.com --json) -join "`n"
    Assert ($LASTEXITCODE -eq 0) "dnskit dnssec example.com --json exited with 0 (got $LASTEXITCODE)"
    Assert (($dnssec | ConvertFrom-Json).command -eq 'dnssec') 'the DNSSEC JSON is right'
} finally {
    # --- uninstall, even after a failed check --------------------------------------------
    # The uninstaller restarts itself from %TEMP%, so wait for its results, not the process.
    Start-Process -FilePath "$dir\unins000.exe" -Wait -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART'
    $deadline = (Get-Date).AddSeconds(60)
    while ((Test-Path $dir) -or (Test-Path $uninstallKey)) {
        if ((Get-Date) -gt $deadline) { break }
        Start-Sleep -Milliseconds 500
    }
}
Assert (-not (Test-Path $dir)) "$dir is removed"
Assert (-not (Test-Path $uninstallKey)) 'Apps & features no longer lists dnskit'
$final = Get-UserPath
Assert (-not (Test-PathHas $final.Value $dir)) 'the install folder is off the user PATH'
if (-not (Test-PathHas $before.Value $dir)) {
    Assert ($final.Value -eq ($before.Value -split ';' | Where-Object { $_.Trim() } | Join-String -Separator ';')) `
        'the rest of the user PATH is as it was'
}
Write-Host "dnskit-setup.exe $Version passed the smoke test"
