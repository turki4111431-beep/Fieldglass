[CmdletBinding()]
param(
    [string]$BaselineSource,
    [string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if ($BaselineSource) { $BaselineSource = (Resolve-Path -LiteralPath $BaselineSource).Path }
if (!$OutputDirectory) { $OutputDirectory = Join-Path $project 'target\review-comparison' }
$work = New-Item -ItemType Directory -Path (Join-Path $OutputDirectory ([guid]::NewGuid().ToString('N')))
$OutputDirectory = $work.Parent.FullName
$oldOutput = $env:FIELDGLASS_REVIEW_BENCHMARK_OUTPUT
$oldTarget = $env:CARGO_TARGET_DIR
$expected = Join-Path $project 'benchmarks\review'
$release = '0.8.4'
$pins = @{
    '0.8.2' = '2ca9d8a2fca5c763fa509f2baf73204719f5e1f69123d1637178347204060ef2'
    '0.8.3' = '93a71dd32e47422fcdaf2396df9b82734b75c3daeadc543b54eb197778dbe5a1'
}

function Invoke-ReviewMeasurement([string]$Source, [string]$Name) {
    $env:FIELDGLASS_REVIEW_BENCHMARK_OUTPUT = Join-Path $work.FullName "$Name.json"
    $manifest = Join-Path $Source 'Cargo.toml'
    cargo test --manifest-path $manifest --release --locked --offline --test review_benchmark -- --exact offline_review_comparison
    if ($LASTEXITCODE) { throw "Review regression failed on $Name" }
    $actual = Get-FileHash -LiteralPath $env:FIELDGLASS_REVIEW_BENCHMARK_OUTPUT
    $pinned = Get-FileHash -LiteralPath (Join-Path $expected "$Name.json")
    if ($actual.Hash -ne $pinned.Hash) {
        throw "Predictions differ from the saved $Name results. Inspect $($actual.Path)"
    }
}

try {
    if (!$env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $project 'target' }
    Push-Location -LiteralPath $project
    foreach ($version in $pins.Keys) {
        $file = Join-Path $expected "$version.json"
        if ((Get-FileHash -LiteralPath $file).Hash -ne $pins[$version]) {
            throw "Historical measurement has changed for $version"
        }
    }
    if ($BaselineSource) {
        # Copy only the build inputs to avoid changing the older checkout.
        $prior = $BaselineSource
        $stage = New-Item -ItemType Directory -Path (Join-Path $work.FullName 'baseline')
        foreach ($name in 'Cargo.toml','Cargo.lock','build.rs','app.manifest','website.rc','rust-toolchain.toml','src','data','sample') {
            Copy-Item -LiteralPath (Join-Path $prior $name) -Destination $stage.FullName -Recurse
        }
        $tests = New-Item -ItemType Directory -Path (Join-Path $stage.FullName 'tests')
        foreach ($name in 'corpus.json','evaluation-cases.json') {
            $file = Join-Path $prior "tests\$name"
            if ((Get-FileHash -LiteralPath $file).Hash -ne (Get-FileHash -LiteralPath "tests\$name").Hash) {
                throw "Different fixture bytes in $name"
            }
            Copy-Item -LiteralPath $file -Destination $tests.FullName
        }
        Copy-Item -LiteralPath 'tests\review_benchmark.rs','tests\fixtures' -Destination $tests.FullName -Recurse
        $currentTarget = $env:CARGO_TARGET_DIR
        $env:CARGO_TARGET_DIR = Join-Path $OutputDirectory 'target-0.8.2'
        Invoke-ReviewMeasurement $stage.FullName '0.8.2'
        $env:CARGO_TARGET_DIR = $currentTarget
        $baseFile = Join-Path $work.FullName '0.8.2.json'
        Write-Output 'Rebuilt the supplied baseline in a private staging folder.'
    } else {
        $baseFile = Join-Path $expected '0.8.2.json'
        Write-Output 'Using the measured 0.8.2 predictions. Pass -BaselineSource to rebuild that release.'
    }
    Invoke-ReviewMeasurement $project $release
    $baseline = Get-Content -LiteralPath $baseFile -Raw | ConvertFrom-Json
    $previous = Get-Content -LiteralPath (Join-Path $expected '0.8.3.json') -Raw | ConvertFrom-Json
    $current = Get-Content -LiteralPath (Join-Path $work.FullName "$release.json") -Raw | ConvertFrom-Json
    if ($baseline.version -ne '0.8.2' -or $previous.version -ne '0.8.3' -or $current.version -ne $release) {
        throw 'Unexpected release'
    }
    foreach ($priorResult in $baseline,$previous) {
        if (Compare-Object $priorResult.corpora_sha256 $current.corpora_sha256 -CaseSensitive -SyncWindow 0) {
            throw 'Corpus mismatch'
        }
        if (Compare-Object $priorResult.reviews.predictions $current.reviews.predictions -Property case,input_sha256,expected -CaseSensitive -SyncWindow 0) {
            throw 'Review form or label mismatch'
        }
        $labels = { param($report) $report.observations.predictions | ForEach-Object {
            ConvertTo-Json -InputObject @($_.suite,$_.case,$_.expected) -Compress -Depth 4
        } }
        if (Compare-Object (& $labels $priorResult) (& $labels $current) -CaseSensitive -SyncWindow 0) {
            throw 'Observation case or label mismatch'
        }
    }
    foreach ($section in 'observations','reviews') {
        Write-Output $current.$section.unit
        foreach ($result in $baseline,$previous,$current) {
            $result.$section.overall | Select-Object @{Name='Version';Expression={$result.version}},tp,fp,fn,precision,recall
        }
    }
    Write-Output "Prediction files match. Results saved in $($work.FullName)"
} finally {
    Pop-Location
    $env:FIELDGLASS_REVIEW_BENCHMARK_OUTPUT = $oldOutput
    $env:CARGO_TARGET_DIR = $oldTarget
}
