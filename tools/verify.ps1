[CmdletBinding()]
param([string]$BuildDirectory, [string]$BenchmarkFile)
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $project
$oldTarget = $env:CARGO_TARGET_DIR
$oldOutput = $env:FIELDGLASS_BENCHMARK_OUTPUT
try {
    if ($BuildDirectory) { $env:CARGO_TARGET_DIR = [IO.Path]::GetFullPath($BuildDirectory) }
    if (!$env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $project 'target' }
    if (!$BenchmarkFile) { $BenchmarkFile = Join-Path $env:CARGO_TARGET_DIR 'benchmarks.json' }
    $env:FIELDGLASS_BENCHMARK_OUTPUT = [IO.Path]::GetFullPath($BenchmarkFile)
    cargo fmt --all -- --check
    if ($LASTEXITCODE) { throw 'Rust formatting check failed' }
    cargo test --release --locked
    if ($LASTEXITCODE) { throw 'Release tests failed' }
    cargo build --release --locked --bins
    if ($LASTEXITCODE) { throw 'Build failed' }
    Get-FileHash -Algorithm SHA256 -Path (Join-Path $env:CARGO_TARGET_DIR 'release\fieldglass*.exe') | Format-List Path,Hash
    Write-Output "Benchmarks saved to $env:FIELDGLASS_BENCHMARK_OUTPUT"
} finally {
    $env:CARGO_TARGET_DIR = $oldTarget
    $env:FIELDGLASS_BENCHMARK_OUTPUT = $oldOutput
    Pop-Location
}
