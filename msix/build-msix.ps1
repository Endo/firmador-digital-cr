param(
    [string]$Version = "1.0.0",
    [string]$ExePath = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
if (-not $ExePath) {
    $ExePath = Join-Path $RepoRoot "release\firmador-digital-cr-v$Version.exe"
}
if (-not (Test-Path -LiteralPath $ExePath)) {
    throw "Executable not found: $ExePath"
}

$MakeAppx = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter "makeappx.exe" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match "x64" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName

if (-not $MakeAppx) {
    throw "makeappx.exe not found in Windows 10/11 SDK."
}

$StageDir = Join-Path $PSScriptRoot "stage"
if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
New-Item -ItemType Directory -Path (Join-Path $StageDir "Assets") -Force | Out-Null

Copy-Item -LiteralPath (Join-Path $PSScriptRoot "AppxManifest.xml") -Destination (Join-Path $StageDir "AppxManifest.xml")
Copy-Item -Path (Join-Path $PSScriptRoot "Assets\*.png") -Destination (Join-Path $StageDir "Assets\")
Copy-Item -LiteralPath $ExePath -Destination (Join-Path $StageDir "firmador-digital-cr.exe")

$SdkDir = Split-Path -Parent $MakeAppx
$MakePri = Join-Path $SdkDir "makepri.exe"
if (Test-Path -LiteralPath $MakePri) {
    $PriCfg = Join-Path $PSScriptRoot "priconfig.xml"
    & $MakePri createconfig /cf $PriCfg /dq es /o
    if ($LASTEXITCODE -ne 0) { throw "makepri createconfig failed" }
    & $MakePri new /pr $StageDir /cf $PriCfg /of (Join-Path $StageDir "resources.pri") /o
    if ($LASTEXITCODE -ne 0) { throw "makepri new failed" }
    Remove-Item $PriCfg -Force -ErrorAction SilentlyContinue
}

$OutMsix = Join-Path $RepoRoot "release\FirmadorDigitalCR-$Version.0-x64.msix"
if (Test-Path $OutMsix) { Remove-Item $OutMsix -Force }

Write-Host "Packing MSIX using $MakeAppx ..."
& $MakeAppx pack /d $StageDir /p $OutMsix /o
if ($LASTEXITCODE -ne 0) {
    throw "makeappx pack failed with exit code $LASTEXITCODE"
}

Remove-Item $StageDir -Recurse -Force
$hash = (Get-FileHash $OutMsix -Algorithm SHA256).Hash.ToLower()
Write-Host "SUCCESS: $OutMsix"
Write-Host "SHA256:  $hash"
