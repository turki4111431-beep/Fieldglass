#requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BaselineExecutable,
    [Parameter(Mandatory)][string]$Executable,
    [string]$Workspace = $PSScriptRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$utf8=[Text.UTF8Encoding]::new($false,$true)
$pin='7c03aec6aed0bbcd88909a8cab687962228dc962381bb8fca8450c0e464e02c8'
function Get-HoldoutDigest([string]$File) {
    (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Invoke-HoldoutCli([string]$Program,[string]$Database,[string[]]$Tokens) {
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$Program
    $start.CreateNoWindow=$true
    $start.UseShellExecute=$false
    $start.RedirectStandardOutput=$true
    $start.RedirectStandardError=$true
    $start.StandardOutputEncoding=$utf8
    $start.StandardErrorEncoding=$utf8
    foreach($word in (@('--db',$Database)+$Tokens)){ $start.ArgumentList.Add($word) }
    $child=[Diagnostics.Process]::Start($start)
    try {
        $stdout=$child.StandardOutput.ReadToEndAsync()
        $stderr=$child.StandardError.ReadToEndAsync()
        if(!$child.WaitForExit(30000)){
            $child.Kill($true)
            throw "CLI timeout during $($Tokens[0])"
        }
        $child.WaitForExit()
        $out=$stdout.GetAwaiter().GetResult()
        $err=$stderr.GetAwaiter().GetResult()
        if($Tokens[0] -ne 'review' -and ($child.ExitCode -ne 0 -or $err.Trim().Length -gt 0)){
            throw "CLI setup/export failed during $($Tokens[0]) with exit code $($child.ExitCode)"
        }
        [pscustomobject]@{ExitCode=$child.ExitCode;Message=$err.Trim();Output=$out.Trim()}
    } finally {
        $child.Dispose()
    }
}

function Get-HoldoutFinding([string]$Program,[string]$Database,[string]$File) {
    $null=Invoke-HoldoutCli $Program $Database @('export-json','1','1',$File)
    $report=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($File,$utf8)) -Depth 50
    if($report.run -ne 1 -or $report.artifacts.Count -ne 1 -or $report.artifacts[0].sha256 -cne $suite.ledger_sha256 -or
        $report.findings.Count -ne 1 -or $report.findings[0].id -cnotmatch '^FG-[0-9a-f]{64}$'){
        throw 'Generated fixture did not produce the expected single scoped review record'
    }
    $report.findings[0]
}

function Get-HoldoutDiagnostic([string]$Message) {
    # A nonzero process exit is never enough to count as correct.
    switch -Regex ($Message) {
        '^The observed outcome must differ' {return 'difference'}
        '^Complete the manual evidence record' {return 'record'}
        '^The control must match the expectation' {return 'outcome'}
        '^Provide three distinct record references' {return 'distinct'}
        '^Provide preconditions and 1' {return 'steps'}
        '^This decision does not accept an evidence record' {return 'extras'}
        '^Reproduction record does not belong to this project and run' {return 'scope'}
        '^Use a distinct primary finding in this run' {return 'duplicate'}
        '^(Review|Evidence|Record|Transcript|Reproduction|The review|Each review|Provide|Expected|Manual).*(printable|visible|formatting character|invisible|nonprinting|control character|non-printing)' {return 'invisible'}
        '^(Invalid review JSON|A SHA-256 reference|The artifact digest|Independent operator evidence|The review decision|Invalid or incomplete CVSS|Verification requires a control)' {return 'other_validation'}
        '(sqlite|database|cannot find|cannot access|access is denied|denied by|os error|not found|file is used|permission denied|timed out|memory allocation|panic|stack overflow)' {return 'infrastructure'}
        default {return 'unrecognized'}
    }
}

function Measure-HoldoutResults([object[]]$Rows) {
    $scored=@($Rows | Where-Object { $_.result -in 'match','label_mismatch' })
    $errors=$Rows.Count-$scored.Count
    [ordered]@{
        submitted=$Rows.Count
        correct=@($scored | Where-Object result -EQ 'match').Count
        label_mismatches=@($scored | Where-Object result -EQ 'label_mismatch').Count
        false_accepts=@($scored | Where-Object { !$_.expected -and $_.accepted }).Count
        false_rejections=@($scored | Where-Object { $_.expected -and !$_.accepted }).Count
        unresolved_errors=$errors
        exact_fraction=if(!$errors -and $Rows.Count -gt 0) {
            @($scored | Where-Object result -EQ 'match').Count / $Rows.Count
        } else {$null}
    }
}

$root=(Resolve-Path -LiteralPath $Workspace).Path
$stage=(New-Item -ItemType Directory -Path (Join-Path $root ('heldout-'+[guid]::NewGuid().ToString('N')))).FullName
Write-Output "Private run at $stage"
$summaryPath=Join-Path $stage 'result.json'
$summary=[ordered]@{status='infrastructure_failure';cases_sha256=$pin;executables=[ordered]@{};measurements=[ordered]@{}}
try {
    $caseFile=Join-Path $PSScriptRoot 'cases.json'
    if((Get-HoldoutDigest $caseFile) -cne $pin){throw 'Case freeze hash mismatch'}
    $suite=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($caseFile,$utf8)) -Depth 50
    if($suite.cases.Count -ne 26 -or @($suite.cases.id | Sort-Object -Unique).Count -ne 26){throw 'Case index mismatch'}
    $ledger=Join-Path $stage 'ledger.json'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'ledger.json') -Destination $ledger
    if((Get-HoldoutDigest $ledger) -cne $suite.ledger_sha256){throw 'Ledger hash mismatch'}
    $tools=[ordered]@{baseline=(Resolve-Path -LiteralPath $BaselineExecutable).Path;candidate=(Resolve-Path -LiteralPath $Executable).Path}
    $rows=@{baseline=[Collections.Generic.List[object]]::new();candidate=[Collections.Generic.List[object]]::new()}
    foreach($name in $tools.Keys){$summary.executables[$name]=Get-HoldoutDigest $tools[$name]}
    if($summary.executables.baseline -ceq $summary.executables.candidate){throw 'Two distinct CLI builds are required'}
    $binding=$null
    $forms=[Collections.Generic.HashSet[string]]::new()
    foreach($case in $suite.cases){
        $prefix=Join-Path $stage $case.id
        $before=@{}
        foreach($name in $tools.Keys){
            $database="$prefix-$name.db"
            $null=Invoke-HoldoutCli $tools[$name] $database @('import',$ledger)
            $before[$name]=Get-HoldoutFinding $tools[$name] $database "$prefix-$name-before.json"
            if($null -eq $binding){$binding=$before[$name].id}
            if($before[$name].id -cne $binding){throw 'Finding identity changed between isolated imports'}
        }
        $file="$prefix.json"
        # A single, byte-identical on-disk form for both builds. No JSON reserialization.
        [IO.File]::WriteAllText($file,$case.body.Replace('__RUN_FINDING__',$binding),$utf8)
        $digest=Get-HoldoutDigest $file
        if(!$forms.Add($digest)){throw 'Duplicate materialized form'}
        $record=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($file,$utf8)) -Depth 50
        foreach($name in $tools.Keys){
            $database="$prefix-$name.db"
            if((Get-HoldoutDigest $file) -cne $digest){throw 'A submitted form changed before replay'}
            $attempt=Invoke-HoldoutCli $tools[$name] $database @('review','1','1',$file)
            $after=Get-HoldoutFinding $tools[$name] $database "$prefix-$name-after.json"
            if((Get-HoldoutDigest $file) -cne $digest -or (Get-HoldoutDigest $ledger) -cne $suite.ledger_sha256){throw 'Input changed during replay'}
            $decision=$null
            $diagnostic='unrecognized'
            $verdict='unexpected_error'
            $same=($before[$name] | ConvertTo-Json -Depth 50 -Compress) -ceq ($after | ConvertTo-Json -Depth 50 -Compress)
            if($attempt.ExitCode -eq 0 -and !$attempt.Message){
                if(!$same -and $after.id -ceq $binding -and $after.verification_state -ceq $record.state -and
                    $after.impact_verified -eq ($record.state -ceq 'Verified')){
                    $decision=$true
                    $diagnostic='accepted'
                } else {
                    $diagnostic='inconsistent_saved_decision'
                }
            } elseif($attempt.ExitCode -eq 1 -and $attempt.Message) {
                $diagnostic=Get-HoldoutDiagnostic $attempt.Message
                if($diagnostic -eq 'infrastructure'){throw 'Review encountered a runtime or storage failure'}
                if(!$same){
                    $diagnostic='rejection_changed_saved_state'
                } elseif($diagnostic -ne 'unrecognized'){
                    $decision=$false
                }
            }
            if($null -ne $decision){
                if($decision -ne $case.accept){$verdict='label_mismatch'}
                elseif($decision -or $diagnostic -eq $case.reason -or
                    ($case.reason -eq 'invisible' -and $diagnostic -in 'record','steps','distinct')){
                    $verdict='match'
                } else {
                    $verdict='unexpected_rejection_reason'
                }
            }
            $rows[$name].Add([ordered]@{case=$case.id;group=$case.group;input_sha256=$digest;expected=$case.accept;accepted=$decision;diagnostic=$diagnostic;result=$verdict})
        }
    }
    foreach($name in $tools.Keys){
        if((Get-HoldoutDigest $tools[$name]) -cne $summary.executables[$name]){throw 'CLI changed during replay'}
        $cohort=$rows[$name].ToArray()
        $summary.measurements[$name]=[ordered]@{
            overall=Measure-HoldoutResults $cohort
            guide=Measure-HoldoutResults @($cohort | Where-Object group -EQ 'guide')
            visible_text=Measure-HoldoutResults @($cohort | Where-Object group -EQ 'visible-text')
            observations=$cohort
        }
    }
    $summary.status='complete'
    foreach($name in $tools.Keys){
        $t=$summary.measurements[$name].overall
        if($t.unresolved_errors){$summary.status='unexpected_error'}
        Write-Output "$name total $($t.submitted), correct $($t.correct), label mismatches $($t.label_mismatches), unresolved $($t.unresolved_errors)"
    }
} catch {
    $summary.status='infrastructure_failure'
    $summary.failure=$_.Exception.Message
    throw
} finally {
    [IO.File]::WriteAllText($summaryPath,($summary | ConvertTo-Json -Depth 50),$utf8)
}
if($summary.status -ne 'complete'){throw 'Unexpected CLI diagnostics or persistence errors. Do not score this run.'}
if($summary.measurements.candidate.overall.label_mismatches){throw 'Completed with candidate label mismatches. See result.json.'}
