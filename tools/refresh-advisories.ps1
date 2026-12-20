[CmdletBinding(DefaultParameterSetName='Verify')]
param(
    [Parameter(ParameterSetName='Verify')][switch]$VerifyOnly,
    [Parameter(ParameterSetName='Stage',Mandatory)][string]$StageDirectory
)
$ErrorActionPreference = 'Stop'
if ($PSCmdlet.ParameterSetName -eq 'Verify') {
    $directory = (Resolve-Path (Join-Path $PSScriptRoot '../data')).Path
    $data = Join-Path $directory 'advisories.json'
    $metadata = Get-Content -LiteralPath (Join-Path $directory 'advisory-snapshot.json') -Raw | ConvertFrom-Json
    $rows = @(Get-Content -LiteralPath $data -Raw | ConvertFrom-Json)
    if ((Get-FileHash -LiteralPath $data).Hash -ne $metadata.sha256 -or $rows.Count -ne $metadata.ranges -or $metadata.ecosystem -ne 'npm') {
        throw 'Bundled advisory snapshot failed verification'
    }
    Write-Output "Verified $($rows.Count) npm advisory ranges with the $($metadata.captured_on) snapshot digest."
    return
}
$folder = New-Item -ItemType Directory -Path $StageDirectory
$headers = @{Accept='application/vnd.github+json'; 'User-Agent'='fieldglass-advisory-builder'}
$base = 'https://api.github.com/advisories'
$addresses = @("$base/GHSA-35jh-r3h4-6jhm", "$base/GHSA-xvch-5gv4-984h", "$($base)?ecosystem=npm&type=reviewed&per_page=100&sort=updated&is_withdrawn=false")
$records = foreach ($address in $addresses) {
    foreach ($advisory in (Invoke-RestMethod -Uri $address -Headers $headers -TimeoutSec 30)) {
        if ($advisory.withdrawn_at) { continue }
        foreach ($vulnerability in $advisory.vulnerabilities) {
            if ($vulnerability.package.ecosystem -eq 'npm') {
                [ordered]@{id=$advisory.ghsa_id; package=$vulnerability.package.name; range=$vulnerability.vulnerable_version_range; level=$advisory.severity}
            }
        }
    }
}
$rows = @($records | Sort-Object { "$($_.id) $($_.package) $($_.range)" } -Unique)
if ($rows.Count -lt 4 -or $rows.Where({!$_.id -or !$_.package -or !$_.range -or !$_.level}).Count) {
    throw 'Incomplete advisory feed'
}
$data = Join-Path $folder.FullName 'advisories.json'
[IO.File]::WriteAllText($data, ((ConvertTo-Json -InputObject $rows -Depth 4).Replace([Environment]::NewLine, [string][char]10)))
$metadata = [ordered]@{
    ecosystem='npm'
    source=$base
    captured_on=(Get-Date -AsUTC -Format 'yyyy-MM-dd')
    sha256=(Get-FileHash -LiteralPath $data).Hash.ToLowerInvariant()
    ranges=$rows.Count
    provenance='Recent reviewed npm advisories and the named compatibility entries. Withdrawn advisories are excluded. Bounded extract.'
}
[IO.File]::WriteAllText((Join-Path $folder.FullName 'advisory-snapshot.json'), (ConvertTo-Json -InputObject $metadata))
Write-Output "Staged $($rows.Count) ranges. Review the version range diff and run the release tests before replacing the bundled snapshot."
