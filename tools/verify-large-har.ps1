[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable, [Parameter(Mandatory)][string]$Directory, [switch]$KeepFixture)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$cli = (Resolve-Path $Executable).Path
$folder = New-Item -ItemType Directory -Path (Join-Path (Resolve-Path $Directory).Path ('quality-har-' + [guid]::NewGuid().ToString('N')))
$db = Join-Path $folder.FullName 'state.sqlite'
$file = Join-Path $folder.FullName 'large.har'
$prefix = '{"log":{"entries":[{"request":{"method":"GET","url":"https://fixture.invalid/oversized"},"response":{"status":200,"headers":[],"content":{"mimeType":"application/json","text":"'
$suffix = '"}}},{"request":{"method":"GET","url":"https://fixture.invalid/final"},"response":{"status":200,"headers":[],"content":{"mimeType":"application/javascript","text":"box.innerHTML=location.hash;"}}}]}}'
try {
    $stream = [IO.File]::Create($file)
    try {
        $head = [Text.Encoding]::ASCII.GetBytes($prefix)
        $tail = [Text.Encoding]::ASCII.GetBytes($suffix)
        $fill = [Text.Encoding]::ASCII.GetBytes(('x' * 1MB))
        [long]$left = 1GB - $head.Length - $tail.Length
        $stream.Write($head, 0, $head.Length)
        while ($left -gt 0) {
            [int]$chunk = [Math]::Min($left, $fill.Length)
            $stream.Write($fill, 0, $chunk)
            $left -= $chunk
        }
        $stream.Write($tail, 0, $tail.Length)
    } finally {
        $stream.Dispose()
    }
    if ((Get-Item -LiteralPath $file).Length -ne 1GB) { throw 'Incorrect fixture length' }
    $config = Join-Path $folder.FullName 'analysis.json'
    [IO.File]::WriteAllText($config, '{"profile":"MaximumQuality","body_mib":1}')
    & $cli --db $db configure $config
    if ($LASTEXITCODE) { throw 'Profile configuration failed' }
    $importOutput = Join-Path $folder.FullName 'import.txt'
    $importErrors = Join-Path $folder.FullName 'import-errors.txt'
    $arguments = @('--db', ('"' + $db + '"'), 'import', ('"' + $file + '"'))
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $process = Start-Process -FilePath $cli -ArgumentList $arguments -WindowStyle Hidden -RedirectStandardOutput $importOutput -RedirectStandardError $importErrors -PassThru
    [long]$peak = 0
    while (!$process.HasExited) {
        try { $peak = [Math]::Max($peak, $process.PeakWorkingSet64) } catch [InvalidOperationException] {}
        Start-Sleep -Milliseconds 20
        $process.Refresh()
    }
    $timer.Stop()
    if ($peak -le 0) { throw 'Process peak working set was unavailable' }
    if ($process.ExitCode -ne 1) { throw "Import exit was $($process.ExitCode), expected incomplete coverage (1)" }
    $report = Join-Path $folder.FullName 'run-1.html'
    & $cli --db $db export 1 1 $report
    if ($LASTEXITCODE) { throw 'Persisted run export failed' }
    $html = Get-Content -LiteralPath $report -Raw
    foreach ($fragment in @('2 imported', '2 analyzed', '0 skipped', '0 failed', 'Body budget exceeded', 'Analyzed body', 'DOM-001', 'https://fixture.invalid/final')) {
        if (!$html.Contains($fragment)) { throw "Persisted report missing $fragment" }
    }
    $result = & $cli --db $db scan 1 2> (Join-Path $folder.FullName 'rescan-errors.txt') | Out-String | ConvertFrom-Json
    $coverage = $result.assets[0].result.coverage
    if ($LASTEXITCODE -ne 1 -or $result.cached -ne 1 -or $coverage.imported -ne 2 -or $coverage.analyzed -ne 2 -or $coverage.skipped -ne 0 -or $coverage.failed -ne 0 -or !$coverage.enumerated -or $coverage.bodies.'Body budget exceeded' -ne 1 -or $coverage.bodies.'Analyzed body' -ne 1 -or $result.assets[0].result.documents[0].entry -ne 2) {
        throw 'Persisted cache did not preserve exact coverage counters and final entry'
    }
    [ordered]@{
        bytes = 1GB
        body_budget_bytes = 1MB
        elapsed_ms = [Math]::Round($timer.Elapsed.TotalMilliseconds, 2)
        peak_working_set_bytes = $peak
        peak_method = 'Windows process lifetime PeakWorkingSet64 read at 20 ms intervals during cold import'
        coverage = $coverage
        reopened_report = $true
        cached_rescan = $true
    } | ConvertTo-Json -Depth 6
} finally {
    if (!$KeepFixture -and (Test-Path -LiteralPath $file)) {
        Remove-Item -LiteralPath $file
    }
}
exit 0
