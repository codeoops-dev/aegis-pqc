# Build and formally verify the Ada/SPARK policy core on Windows.
# Uses the 8.3 short path for LOCALAPPDATA to avoid gprbuild space-in-path issues
# and automatically locates the bundled gnatprove RTS directory.

$ErrorActionPreference = "Stop"

$fso = New-Object -ComObject Scripting.FileSystemObject
$shortLocalAppData = $fso.GetFolder($env:LOCALAPPDATA).ShortPath
$env:LOCALAPPDATA = $shortLocalAppData

$repoRoot = Split-Path -Parent $PSScriptRoot
$sparkDir = Join-Path $repoRoot "crates\aegis-policy-spark"

Push-Location $sparkDir
try {
    Write-Host "==> Building aegis-policy-spark (encapsulated DLL)..." -ForegroundColor Cyan
    alr -n build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $rtsDir = Get-ChildItem "$shortLocalAppData\alire\cache\releases\gnatprove_*\libexec\spark\lib\gcc\x86_64-w64-mingw32\*" -Directory |
        Select-Object -First 1 -ExpandProperty FullName

    Write-Host "==> Running gnatprove (--level=2 --warnings=error)..." -ForegroundColor Cyan
    if ($rtsDir) {
        alr -n exec -- gnatprove -P aegis_policy.gpr "--RTS=$rtsDir" --level=2 --warnings=error --report=all
    } else {
        alr -n exec -- gnatprove -P aegis_policy.gpr --level=2 --warnings=error --report=all
    }
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
