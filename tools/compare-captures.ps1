[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Baseline,
    [Parameter(Mandatory)][string]$Candidate,
    [Parameter(Mandatory)][string]$Directory,
    [string]$Capture,
    [switch]$EvidenceUpgrade
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$old = (Resolve-Path -LiteralPath $Baseline).Path
$new = (Resolve-Path -LiteralPath $Candidate).Path
$folder = New-Item -ItemType Directory -Path (Join-Path (Resolve-Path -LiteralPath $Directory).Path ('capture-comparison-' + [guid]::NewGuid().ToString('N')))
$dataset = if ($EvidenceUpgrade) { 'evidence-evaluation.json' } else { 'deep-evaluation.json' }
$truth = Get-Content -LiteralPath (Join-Path $PSScriptRoot "../tests/$dataset") -Raw | ConvertFrom-Json
$tracked = if ($EvidenceUpgrade) { @('SEC-001','HDR-007') } else { @('CSP-001','SESSION-001','MIX-001','CORS-002') }
$fixtures = Join-Path $folder.FullName 'evaluation.har'
$entries = foreach ($case in $truth) {
    $url = 'https://fixture.invalid/' + $case.id
    $headers = @(@{name='Content-Type';value=$case.mime},@{name='X-Content-Type-Options';value='nosniff'})
    foreach ($h in $case.headers.PSObject.Properties) { $headers += @{name=$h.Name;value=$h.Value} }
    $status = if ($null -eq $case.status) { 200 } else { $case.status }
    $content = @{mimeType=$case.mime}
    if ($null -ne $case.body) { $content['text']=$case.body }
    @{request=@{method='GET';url=$url;headers=@()};response=@{status=$status;headers=$headers;content=$content}}
}
[IO.File]::WriteAllText($fixtures, (@{log=@{entries=@($entries)}} | ConvertTo-Json -Depth 10 -Compress))
function Measure-Capture([string]$Exe, [string]$Tag, [string]$Path, [bool]$Score) {
    $db = Join-Path $folder.FullName ($Tag + '.sqlite')
    $errors = Join-Path $folder.FullName ($Tag + '-errors.txt')
    $null = & $Exe --db $db profile quality
    if ($LASTEXITCODE) { throw "Could not select Maximum Quality ($Tag)" }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $importLog = Join-Path $folder.FullName ($Tag + '-import-errors.txt')
    $null = & $Exe --db $db import $Path 2> $importLog
    $importCode = $LASTEXITCODE
    $clock.Stop()
    $data = (& $Exe --db $db scan 1 2> $errors | Out-String | ConvertFrom-Json)
    if (!$data.assets -or $importCode -notin @(0,1) -or $LASTEXITCODE -notin @(0,1)) {throw "No saved scan for $Tag"}
    $asset = $data.assets[0].result
    $c = $asset.coverage
    $bodyAttempts = @($c.modules.PSObject.Properties | Where-Object {$_.Name -in @('HTML','JS','JSON','XML','XHTML','CSS','YAML')} | ForEach-Object Value) | Measure-Object -Sum
    $parsed = @($asset.documents).Count
    $cacheRecovered = [int]$c.bodies.'Recovered cached representation'
    $freshParsed = $parsed - $cacheRecovered
    $details = [ordered]@{
        cold_import_ms=[Math]::Round($clock.Elapsed.TotalMilliseconds,2)
        imported=$c.imported; metadata_analyzed=$c.analyzed; failed=$c.failed; skipped=$c.skipped
        body_outcomes=$c.bodies; parsed_body_records=$parsed
        parser_attempts=$bodyAttempts.Sum
        parser_success_rate=if ($bodyAttempts.Sum) {$freshParsed / $bodyAttempts.Sum} else {$null}
        recovered_cached_bodies=$cacheRecovered
        parsed_bodies_per_import=if ($c.imported) {$parsed / $c.imported} else {$null}
        findings=@($asset.issues).Count
        executed_rules=@($asset.rule_runs.PSObject.Properties).Count
        low_observations=@($asset.issues | Where-Object {$_.severity -eq 'Low'}).Count
        findings_with_capture_references=if ($asset.evidence_entries) {@($asset.evidence_entries.PSObject.Properties).Count} else {0}
    }
    if ($c.diagnostics) {
        $details['diagnostic_causes'] = @($c.diagnostics | Group-Object -Property stage,reason,recovery | ForEach-Object {$_.Name})
    }
    if ($Score) {
        $tp=0; $fp=0; $fn=0; $tn=0
        foreach ($case in $truth) {
            $url = 'https://fixture.invalid/' + $case.id
            $actual = @($asset.issues | Where-Object {$_.url -eq $url} | ForEach-Object rule)
            foreach ($rule in $tracked) {
                if ($rule -in $case.expected) {if ($rule -in $actual) {$tp++} else {$fn++}}
                else {if ($rule -in $actual) {$fp++} else {$tn++}}
            }
        }
        $details['rule_scores']=[ordered]@{
            true_positive=$tp;false_positive=$fp;false_negative=$fn;true_negative=$tn
            precision=if ($tp+$fp) {$tp/($tp+$fp)} else {$null}
            recall=if ($tp+$fn) {$tp/($tp+$fn)} else {$null}
            false_positive_rate=if ($fp+$tn) {$fp/($fp+$tn)} else {$null}
        }
    }
    return $details
}

$result=[ordered]@{
    method='Cold import with a fresh SQLite database per executable. Read saved coverage via a cached rescan. A parsed row includes a partial structural result. Rules are scored only on the frozen synthetic labels.'
    synthetic_cases=$truth.Count
    corpus=$dataset
    tracked_rules=$tracked
    synthetic_baseline=(Measure-Capture $old 'baseline-synthetic' $fixtures $true)
    synthetic_candidate=(Measure-Capture $new 'candidate-synthetic' $fixtures $true)
}
if ($Capture) {
    $p=if ([IO.Path]::IsPathFullyQualified($Capture)) { $Capture } else { (Get-Item -LiteralPath $Capture).FullName }
    if (!(Test-Path -LiteralPath $p -PathType Leaf)) {throw 'Capture file unavailable'}
    $result['authorized_capture_baseline']=Measure-Capture $old 'baseline-local' $p $false
    $result['authorized_capture_candidate']=Measure-Capture $new 'candidate-local' $p $false
}
$result | ConvertTo-Json -Depth 10

