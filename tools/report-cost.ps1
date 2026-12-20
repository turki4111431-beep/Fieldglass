[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [string]$BuildDirectory
)
$ErrorActionPreference = 'Stop'
$prior = (Resolve-Path -LiteralPath $Source).Path
$stage = (New-Item -ItemType Directory -Path (Join-Path $WorkDirectory ([guid]::NewGuid().ToString('N')))).FullName
$oldCost = $env:FIELDGLASS_REPORT_COST
$oldTarget = $env:CARGO_TARGET_DIR
try {
    foreach ($name in 'Cargo.toml','Cargo.lock','build.rs','app.manifest','website.rc','rust-toolchain.toml','src','data','sample','vendor') {
        $inputFile=Join-Path $prior $name
        if(Test-Path -LiteralPath $inputFile) { Copy-Item -LiteralPath $inputFile -Destination $stage -Recurse }
    }
    $null=New-Item -ItemType Directory -Path "$stage\tests"
    Copy-Item -LiteralPath "$PSScriptRoot\report-cost.rs" -Destination "$stage\tests\report_cost.rs"
    $env:FIELDGLASS_REPORT_COST=Join-Path $stage 'cost.json'
    $env:CARGO_TARGET_DIR=if ($BuildDirectory) { [IO.Path]::GetFullPath($BuildDirectory) } else { Join-Path (Split-Path $stage -Parent) 'target' }
    Push-Location -LiteralPath $stage
    try {
        cargo test --release --locked --offline --test report_cost
        if ($LASTEXITCODE) { throw 'Rendering benchmark failed' }
        Get-Content -LiteralPath $env:FIELDGLASS_REPORT_COST -Raw
    } finally { Pop-Location }
} finally {
    $env:CARGO_TARGET_DIR=$oldTarget
    $env:FIELDGLASS_REPORT_COST=$oldCost
}
