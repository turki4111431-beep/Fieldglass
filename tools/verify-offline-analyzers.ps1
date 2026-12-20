[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$ToolDirectory,
    [Parameter(Mandatory)][string]$WorkDirectory,
    [string]$BaselineExecutable
)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$cli=(Resolve-Path -LiteralPath $Executable).Path
$baseline=if($BaselineExecutable){(Resolve-Path -LiteralPath $BaselineExecutable).Path}else{$cli}
$env:FIELDGLASS_OFFLINE_TOOLS=(Resolve-Path -LiteralPath $ToolDirectory).Path
$work=New-Item -ItemType Directory -Path (Join-Path (Resolve-Path -LiteralPath $WorkDirectory).Path ('fieldglass-offline-tests-'+[guid]::NewGuid().ToString('N')))
$db=Join-Path $work.FullName 'upgraded.db'
$oldDb=Join-Path $work.FullName 'baseline.db'
$har=Join-Path $work.FullName 'fixture.har'
$version='HTTP/1.1'

function New-Entry($uri,$headers,$body) {
    [ordered]@{
        startedDateTime='2026-01-01T00:00:00.000Z';time=1;timings=@{send=0;wait=1;receive=0};cache=@{}
        request=@{url=$uri;method='GET';httpVersion=$version;headers=@(@{name='Host';value='fixture.invalid'});queryString=@();cookies=@();headersSize=-1;bodySize=0}
        response=@{status=200;statusText='OK';httpVersion=$version;headers=$headers;cookies=@();content=@{mimeType='text/html';text=$body;size=$body.Length};redirectURL='';headersSize=-1;bodySize=$body.Length}
    }
}

function Export-Json($binary,$database,$project,$run,$file) {
    $path=Join-Path $work.FullName $file
    $null=& $binary --db $database export-json $project $run $path
    if($LASTEXITCODE -ne 0){throw "JSON report export failed for $file"}
    Get-Content -Raw -LiteralPath $path | ConvertFrom-Json
}

function Score($positive,$negative) {
    $tp=[int]$positive
    $fp=[int]$negative
    $precision=if(($tp+$fp) -gt 0){$tp/($tp+$fp)}
    $metrics=[ordered]@{true_positives=$tp;true_negatives=1-$fp;false_positives=$fp;false_negatives=1-$tp;recall=$tp;false_positive_rate=$fp}
    if($null -ne $precision){$metrics.precision=$precision}
    $metrics
}

function Score-Har($report) {
    $hits=@($report.findings.Where({$_.rule -in @('HDR-001','ZAP-10038-1')}) | ForEach-Object {$_.details.'Affected resource'})
    Score ($hits -contains 'http://fixture.invalid/positive') ($hits -contains 'http://fixture.invalid/negative')
}

function Score-Source($report) {
    $hits=@($report.findings.Where({$_.rule -in @('SEC-001','GITLEAKS-github-pat')}) | ForEach-Object {$_.details.'Affected resource'})
    Score ($hits -contains 'positive.js') ($hits -contains 'negative.js')
}

$plain=@(@{name='Content-Type';value='text/html'})
$strong=$plain+@(
    @{name='Content-Security-Policy';value="default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"},
    @{name='X-Content-Type-Options';value='nosniff'},@{name='X-Frame-Options';value='DENY'},
    @{name='Referrer-Policy';value='no-referrer'},@{name='Cache-Control';value='no-store'},
    @{name='Permissions-Policy';value='camera=(), microphone=(), geolocation=()'}
)
$records=@((New-Entry 'http://fixture.invalid/positive' $plain '<html><p>Fixture</p></html>'),
           (New-Entry 'http://fixture.invalid/negative' $strong '<html><p>Fixture</p></html>'))
$records[1].request.httpVersion='h3'
$records[1].response.httpVersion='h3'
$records[1].request.headers=@(
    @{name=':authority';value='fixture.invalid'},@{name=':method';value='GET'},
    @{name=':scheme';value='http'},@{name=':path';value='/negative'}
)
$missing=New-Entry 'http://fixture.invalid/missing' $strong '<html><p>Fixture</p></html>'
$missing.request.method='POST'
$missing.request.bodySize=16
$missing.response.content.Remove('text')
$cached=New-Entry 'http://fixture.invalid/revalidated' @(@{name='ETag';value='"fixture"'}) ''
$cached.response.status=304
$cached.response.statusText='Not Modified'
$head=New-Entry 'http://fixture.invalid/metadata' $strong ''
$head.request.method='HEAD'
$transport=New-Entry 'http://fixture.invalid/transport' @() ''
$transport.response.status=0
$records+=@($missing,$cached,$head,$transport)
[IO.File]::WriteAllText($har, (ConvertTo-Json -Depth 12 -InputObject @{log=@{version='1.2';creator=@{name='Fieldglass fixture';version='1'};entries=$records}}))

foreach($test in @(@{exe=$baseline;db=$oldDb},@{exe=$cli;db=$db})){
    $null=& $test.exe --db $test.db profile quality
    $null=& $test.exe --db $test.db import $har 2>$null
}
$oldHar=Export-Json $baseline $oldDb 1 1 'baseline-har.json'
$clock=[Diagnostics.Stopwatch]::StartNew()
$zap=& $cli --db $db zap 1 | Out-String | ConvertFrom-Json
$zapMs=$clock.ElapsedMilliseconds
if($LASTEXITCODE -ne 0 -or $zap.tool_run.tool -ne 'Zap' -or $zap.tool_run.eligible_inputs -ne 5 -or $zap.tool_run.skipped_inputs -ne 1){throw 'ZAP runtime did not complete the offline HAR plan'}
foreach($gap in @('2 h3 version fields','requests lack an expected request body','responses lack an expected response body','transport failures','HTTP 304','cached representations were unavailable','preclude a response body')){
    if(!$zap.tool_run.incompleteness.Where({$_ -like "*$gap*"})){throw "ZAP capture gap missing: $gap"}
}
if($zap.tool_run.execution -ne 'fresh_passive_run_completed'){throw 'Fresh ZAP completion was not verified'}
$newHar=Export-Json $cli $db 1 2 'upgraded-har.json'
$rule=@($newHar.findings.Where({$_.rule -eq 'HDR-001' -and $_.details.'Affected resource' -like '*/positive'}))
if($rule.Count -ne 1 -or !$rule[0].tool_evidence.Where({$_.rule -eq '10038-1' -and $_.location -eq 'HAR entry 1'})){throw 'ZAP evidence was not attached to the existing observation'}
$zapDetails=@($rule[0].tool_evidence | Where-Object rule -eq '10038-1')
if($zapDetails.Count -ne 1 -or $zapDetails[0].zap.plugin_id -ne '10038' -or $zapDetails[0].zap.name -notmatch 'Content Security Policy' -or !$zapDetails[0].zap.description -or $zapDetails[0].zap.risk -ne 'Medium' -or $zapDetails[0].zap.confidence -eq 'Unspecified'){
    throw 'Pinned ZAP alert metadata was not retained'
}
$frame=@($newHar.findings | Where-Object rule -eq 'ZAP-10020-1' | Where-Object {$_.details.'Affected resource' -like '*/positive'})
if($frame.Count -ne 1 -or $frame[0].title -ne $frame[0].tool_evidence[0].zap.name -or $frame[0].title -notmatch 'Clickjacking|Anti-clickjacking'){
    throw 'Standalone ZAP alert should use its own title'
}
if($newHar.findings.Where({$_.verification_state -eq 'Verified'})){throw 'Passive ZAP evidence was marked verified'}
if($newHar.schema -ne 'fieldglass-evidence-report-v2' -or $newHar.findings.Where({
    $_.impact_verified -or $_.vulnerability_severity -or !$_.manual_checklist.Count
})){throw 'Unexpected passive impact, severity or missing checklist'}
if($rule[0].classification -ne 'Informational observation' -or
    'OWASP ZAP' -notin $rule[0].evidence_sources -or 'Fieldglass' -notin $rule[0].evidence_sources){
    throw 'The shared passive header observation lost its class or sources'
}

$src=New-Item -ItemType Directory -Path (Join-Path $work.FullName 'source-fixture')
$positive='ghp_'+'Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0UvWxyZ0'
[IO.File]::WriteAllText((Join-Path $src.FullName 'positive.js'), ('const access = "'+$positive+'";'))
[IO.File]::WriteAllText((Join-Path $src.FullName 'negative.js'), 'const access = "YOUR_TOKEN";')
$hidden=New-Item -ItemType Directory -Path (Join-Path $src.FullName '.git')
[IO.File]::WriteAllText((Join-Path $hidden.FullName 'excluded.txt'), ('token='+$positive))
$null=& $baseline --db $oldDb authorize $src.FullName
$null=& $baseline --db $oldDb scan 2
$oldSource=Export-Json $baseline $oldDb 2 2 'baseline-source.json'
$null=& $cli --db $db authorize $src.FullName
$clock.Restart()
$leaks=& $cli --db $db gitleaks 2 | Out-String | ConvertFrom-Json
$leaksMs=$clock.ElapsedMilliseconds
if($LASTEXITCODE -ne 0 -or $leaks.tool_run.tool -ne 'Gitleaks' -or $leaks.tool_run.eligible_inputs -ne 2 -or $leaks.tool_run.skipped_inputs -ne 1){throw 'Gitleaks runtime did not complete the isolated directory audit'}
if($leaks.tool_run.normalized_observations -ne 1){throw 'Gitleaks overlap was not consolidated'}
$newSource=Export-Json $cli $db 2 3 'upgraded-source.json'
$rule=@($newSource.findings.Where({$_.tool_evidence.Count -gt 0}))
if($rule.Count -ne 1 -or $rule[0].verification_state -ne 'Needs Manual Verification' -or !$rule[0].tool_evidence.Where({$_.rule -eq 'github-pat' -and $_.location -match 'Source line 1'})){
    throw 'Gitleaks source provenance or verification state incorrect'
}
if($rule[0].classification -ne 'Potential vulnerability' -or $rule[0].impact_verified -or
    $rule[0].vulnerability_severity -or 'Gitleaks' -notin $rule[0].evidence_sources -or
    'Fieldglass' -notin $rule[0].evidence_sources){
    throw 'Gitleaks provenance or passive evidence grading failed'
}
$leaksHtml=Join-Path $work.FullName 'gitleaks.html'
$null=& $cli --db $db export 2 3 $leaksHtml
if($LASTEXITCODE -ne 0){throw 'Gitleaks HTML report export failed'}
foreach($file in @('upgraded-har.json','upgraded-source.json','gitleaks.html')){
    $content=Get-Content -Raw -LiteralPath (Join-Path $work.FullName $file)
    if($content.Contains($positive) -or !$content.Contains('Optional tool provenance')){throw 'Report redaction or provenance failed'}
}
if(($leaks | ConvertTo-Json -Depth 30).Contains($positive)){throw 'Stored/CLI analyzer snapshot disclosed credential material'}

$single=Join-Path $src.FullName 'negative.js'
$null=& $cli --db $db import $single
$singleRun=& $cli --db $db gitleaks 3 | Out-String | ConvertFrom-Json
if($LASTEXITCODE -ne 0 -or $singleRun.tool_run.eligible_inputs -ne 1 -or $singleRun.tool_run.normalized_observations -ne 0){
    throw 'Gitleaks single-file authorization included a sibling or omitted the approved file'
}

$null=& $cli --db $db gitleaks 1 2>$null
if($LASTEXITCODE -eq 0){throw 'A HAR file was accepted as a source project'}
$null=& $cli --db $db authorize $hidden.FullName
if($LASTEXITCODE -ne 0){throw 'Unable to prepare the Git history exclusion fixture'}
$null=& $cli --db $db gitleaks 4 2>$null
if($LASTEXITCODE -eq 0){throw 'Git history was accepted for source inspection'}
$installed=$env:FIELDGLASS_OFFLINE_TOOLS
try {
    $env:FIELDGLASS_OFFLINE_TOOLS=$work.FullName
    $null=& $cli --db $db gitleaks 2 2>$null
    if($LASTEXITCODE -eq 0){throw 'Missing Gitleaks did not fail closed'}
    $history=@(& $cli --db $db history 2)
    if($history.Count -ne 1){throw 'Unavailable analyzer published a run'}
} finally {
    $env:FIELDGLASS_OFFLINE_TOOLS=$installed
}

# Run a real importer failure after a valid entry. Keep native findings available
# in the saved fallback, with no alerts from the partial import.
$broken=New-Entry 'http://fixture.invalid/unreadable?private=synthetic-private-text' $strong '<html>control</html>'
$broken.request.httpVersion='invalid-version'
$badHar=Join-Path $work.FullName 'broken.har'
[IO.File]::WriteAllText($badHar,(ConvertTo-Json -Depth 12 -InputObject @{log=@{version='1.2';creator=@{name='Fieldglass fixture';version='1'};entries=@($records[1],$records[0],$broken)}}))
$null=& $cli --db $db import $badHar 2>$null
$errFile=Join-Path $work.FullName 'failure.txt'
$fallback=& $cli --db $db zap 5 2>$errFile | Out-String
if($LASTEXITCODE -ne 1){throw 'Malformed HTTP version did not stop ZAP'}
$failure=Get-Content -Raw -LiteralPath $errFile
if($failure -notmatch 'ZAP analysis incomplete' -or $failure -notmatch 'HTTP start line' -or $failure.Contains('synthetic-private-text')){
    throw 'Expected a redacted HTTP import failure'
}
$history=@(& $cli --db $db history 5)
if($history.Count -ne 2){throw 'Native and failed optional runs were not saved independently'}
$nativeId=($history[1] -split '\s+')[0]
$fallbackId=($history[0] -split '\s+')[0]
$nativeReport=Export-Json $cli $db 5 $nativeId 'native-only.json'
$failedReport=Export-Json $cli $db 5 $fallbackId 'incomplete-zap.json'
if(!$failedReport.zap_failure -or $failedReport.optional_analyzer -or $failedReport.status -ne 'Incomplete analysis'){
    throw 'Incomplete ZAP status was lost'
}
if(!$nativeReport.findings.Count -or (ConvertTo-Json -InputObject $nativeReport.findings -Depth 10) -ne (ConvertTo-Json -InputObject $failedReport.findings -Depth 10)){
    throw 'Failed ZAP run changed the native findings'
}
$failedHtml=Join-Path $work.FullName 'incomplete-zap.html'
$null=& $cli --db $db export 5 $fallbackId $failedHtml
$html=Get-Content -Raw -LiteralPath $failedHtml
if($html -notmatch 'ZAP analysis incomplete' -or $html.Contains('synthetic-private-text') -or $fallback.Contains('synthetic-private-text')){
    throw 'Incomplete ZAP export or redaction failed'
}

$repeat=& $cli --db $db zap 1 | Out-String | ConvertFrom-Json
if($LASTEXITCODE -ne 0 -or $repeat.tool_run.execution -ne 'fresh_passive_run_completed' -or $repeat.cached -lt 1 -or $repeat.tool_run.normalized_observations -ne $zap.tool_run.normalized_observations){
    throw 'Repeat ZAP run did not distinguish fresh execution from cached native analysis'
}

$benchmark=[ordered]@{
    counting_units='One complete response URL for missing enforcing CSP; one selected source file for the GitHub PAT pattern.'
    dataset='6 synthetic HAR records and 2 scoped source files. Only 2 complete HTML responses and 2 scoped source files are labeled for precision and recall.'
    har=[ordered]@{baseline=(Score-Har $oldHar);upgrade=(Score-Har $newHar);submitted=$zap.tool_run.eligible_inputs;excluded=$zap.tool_run.skipped_inputs;elapsed_ms=$zapMs}
    source=[ordered]@{baseline=(Score-Source $oldSource);upgrade=(Score-Source $newSource);submitted=$leaks.tool_run.eligible_inputs;excluded_items=$leaks.tool_run.skipped_inputs;elapsed_ms=$leaksMs}
}
foreach($scope in @($benchmark.har,$benchmark.source)){
    if($scope.upgrade.true_positives -ne 1 -or $scope.upgrade.false_positives -ne 0){throw 'Labeled control failed'}
}
$metrics=ConvertTo-Json -Depth 8 -InputObject $benchmark
[IO.File]::WriteAllText((Join-Path $work.FullName 'benchmark.json'), $metrics)
$metrics
