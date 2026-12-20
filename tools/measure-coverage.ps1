[CmdletBinding()]
param(
    [string]$Source = (Join-Path $PSScriptRoot '..'),
    [string]$OutputDirectory,
    [string]$BuildDirectory,
    [switch]$IncludeInstalledTools,
    [switch]$IncludeAdapterControls
)
$ErrorActionPreference = 'Stop'
$sourcePath = (Resolve-Path -LiteralPath $Source).Path
if (!$OutputDirectory) { $OutputDirectory = Join-Path $sourcePath 'target\coverage' }
$stage = (New-Item -ItemType Directory -Path (Join-Path $OutputDirectory ([guid]::NewGuid().ToString('N')))).FullName
$oldWrapper = $env:RUSTC_WORKSPACE_WRAPPER
$oldProfile = $env:LLVM_PROFILE_FILE
$oldTools = $env:FIELDGLASS_OFFLINE_TOOLS
$oldTarget = $env:CARGO_TARGET_DIR
$coverageTarget = if ($BuildDirectory) { [IO.Path]::GetFullPath($BuildDirectory) } else { Join-Path (Split-Path $stage -Parent) 'target' }
Push-Location -LiteralPath $sourcePath
try {
    $env:CARGO_TARGET_DIR=$coverageTarget
    $llvm = Join-Path (rustc --print sysroot) 'lib\rustlib\x86_64-pc-windows-msvc\bin'
    $profdata = Join-Path $llvm 'llvm-profdata.exe'
    $cov = Join-Path $llvm 'llvm-cov.exe'
    if (!(Test-Path -LiteralPath $cov)) { throw 'Install llvm-tools-preview for the pinned toolchain.' }
    $wrapper = Join-Path $stage 'instrument.exe'
    rustc --edition 2024 (Join-Path $PSScriptRoot 'coverage-wrapper.rs') -o $wrapper
    if ($LASTEXITCODE) { throw 'Coverage wrapper failed to compile' }
    $env:RUSTC_WORKSPACE_WRAPPER = $wrapper
    $env:LLVM_PROFILE_FILE = Join-Path $stage 'fg-%m-%p.profraw'
    $testArgs = @('test','--locked','--release','--offline','--message-format=json')
    if ($IncludeInstalledTools) { $testArgs += @('--','--include-ignored') }
    cargo @testArgs > "$stage\test.log" 2> "$stage\build.log"
    if ($LASTEXITCODE) { throw "Tests failed. Inspect $stage\test.log and build.log" }
    $objects = @(Get-Content -LiteralPath "$stage\test.log" | Where-Object { $_ -like '{"reason":"compiler-artifact"*' -and $_ -match '"executable":"[^"]+' } |
        ForEach-Object { $_ | ConvertFrom-Json } | Where-Object { $_.profile.test -or $_.target.kind -contains 'bin' } |
        ForEach-Object { $_.executable } | Sort-Object -Unique)
    if ($objects.Count -lt 2) { throw "No test objects in $stage" }
    function Measure-ProductCoverage([string]$prefix, [bool]$withAdapters) {
        $profiles = @(Get-ChildItem -LiteralPath $stage -Filter 'fg-*.profraw' -File | ForEach-Object { $_.FullName })
        if (!$profiles.Count) { throw "No coverage profiles in $stage" }
        & $profdata merge -sparse @profiles -o "$stage\$prefix.profdata" 2> "$stage\$prefix-merge.log"
        if ($LASTEXITCODE) { throw "Profile merge failed in $stage" }
        $covArgs = @("export","-format=lcov","-instr-profile=$stage\$prefix.profdata")
        foreach ($obj in $objects) { $covArgs += @('-object',$obj) }
        & $cov @covArgs > "$stage\$prefix.info" 2> "$stage\$prefix-export.log"
        if ($LASTEXITCODE) { throw "Coverage export failed in $stage" }
        $critical = 'analyze.rs','analyzers.rs','analyzers/gitleaks.rs','capture_body.rs','content.rs','credentials.rs','har.rs','imports.rs','privacy.rs','representation.rs','rules.rs','semantic.rs','sessions.rs','source.rs'
        $decision = 'assessment.rs','evidence.rs','reproduction.rs'
        $base = Join-Path $sourcePath 'src'
        $counts = [ordered]@{}
        $limits = @{}
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($sourceFile in Get-ChildItem -LiteralPath $base -Recurse -File -Filter *.rs | Sort-Object FullName) {
            $key = $sourceFile.FullName.Substring($base.Length+1).Replace('\','/')
            $testStart = Select-String -LiteralPath $sourceFile.FullName -Pattern '^#\[cfg\(test\)\]$' | Select-Object -First 1
            $limits[$key] = if ($testStart) { $testStart.LineNumber } else { [int]::MaxValue }
            $counts[$key] = [ordered]@{covered=0; lines=0}
        }
        $file = $null
        foreach ($line in [IO.File]::ReadLines("$stage\$prefix.info")) {
            if ($line -match '^SF:(.+)$') {
                $path = [IO.Path]::GetFullPath($Matches[1].Replace('/','\'))
                $file = if ($path.StartsWith("$base\",[StringComparison]::OrdinalIgnoreCase)) { $path.Substring($base.Length+1).Replace('\','/') }
            } elseif ($file -and $line -match '^DA:(\d+),(\d+)' -and [int]$Matches[1] -lt $limits[$file]) {
                if (!$seen.Add("$file/$($Matches[1])")) { throw "Duplicate LCOV coordinate for $file" }
                $counts[$file].lines += 1
                if ([long]$Matches[2] -gt 0) { $counts[$file].covered += 1 }
            }
        }
        function Get-LineTotals($Files) {
            $n=0
            $hit=0
            foreach ($key in $Files) {
                if (!$counts.Contains($key) -or !$counts[$key].lines) { throw "Missing instrumented file $key in $stage" }
                $n += $counts[$key].lines
                $hit += $counts[$key].covered
            }
            [ordered]@{covered=$hit;lines=$n;percent=[math]::Round(100*$hit/$n,2)}
        }
        # lib.rs contains only module and constant declarations.
        $production = @($counts.Keys | Where-Object { $_ -ne 'lib.rs' -or $counts[$_].lines })
        $report = [ordered]@{
            version=(Select-String -LiteralPath Cargo.toml -Pattern '^version = "(.+)"$' | Select-Object -First 1).Matches[0].Groups[1].Value
            compiler=(rustc --version)
            installed_tools=[bool]$IncludeInstalledTools
            adapter_controls=$withAdapters
            method='LLVM LCOV executable lines, workspace crates at opt-level 0. Excludes test directories and trailing inline test modules. No product functions excluded.'
            critical_files=$critical
            decision_files=$decision
            critical=(Get-LineTotals $critical)
            decisions=(Get-LineTotals $decision)
            production=(Get-LineTotals $production)
            files=$counts
        }
        $json=ConvertTo-Json -InputObject $report -Depth 8
        [IO.File]::WriteAllText("$stage\$prefix.json",$json)
        $report.critical
        Write-Output "$stage\$prefix.json"
    }
    if ($IncludeAdapterControls) {
        Measure-ProductCoverage "suite-only" $false
        $cli = @($objects | Where-Object { (Split-Path -Leaf $_) -eq 'fieldglass-cli.exe' })
        if ($cli.Count -ne 1) { throw 'Missing instrumented CLI. Check Cargo executable paths.' }
        # A concurrent release build can replace Cargo's plain-named CLI.
        # Only count adapter coverage if this exact executable emits profiles.
        $instrumented = Join-Path $stage 'instrumented-cli.exe'
        Copy-Item -LiteralPath $cli[0] -Destination $instrumented
        $objects = @($objects | Where-Object { $_ -ne $cli[0] }) + @($instrumented)
        $nBefore = @(Get-ChildItem -LiteralPath $stage -Filter 'fg-*.profraw' -File).Count
        $toolHome = if ($oldTools) { $oldTools } else { Join-Path $env:LOCALAPPDATA 'Fieldglass\OfflineTools' }
        & "$PSScriptRoot\verify-offline-analyzers.ps1" -Executable $instrumented -ToolDirectory $toolHome -WorkDirectory $stage > "$stage\adapters.log"
        if (@(Get-ChildItem -LiteralPath $stage -Filter 'fg-*.profraw' -File).Count -le $nBefore) {
            throw 'Adapter controls emitted no coverage profiles. Rerun in a dedicated build directory.'
        }
    }
    Measure-ProductCoverage "summary" ([bool]$IncludeAdapterControls)
} finally {
    Pop-Location
    $env:RUSTC_WORKSPACE_WRAPPER=$oldWrapper
    $env:LLVM_PROFILE_FILE=$oldProfile
    $env:FIELDGLASS_OFFLINE_TOOLS=$oldTools
    $env:CARGO_TARGET_DIR=$oldTarget
}
