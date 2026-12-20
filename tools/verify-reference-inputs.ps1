[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable,[Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
$cli=(Resolve-Path $Executable).Path
$folder=New-Item -ItemType Directory -Path (Join-Path $Directory ('references-'+[guid]::NewGuid().ToString('N')))
$db=Join-Path $folder.FullName 'references.sqlite'
$entries=@()
$fixtures=Get-Content -Raw (Join-Path $PSScriptRoot '../tests/reference-inputs.json')|ConvertFrom-Json
foreach ($item in $fixtures){
    $path=Join-Path $folder.FullName ($item.kind+'.fixture')
    Invoke-WebRequest -UseBasicParsing -Uri $item.url -OutFile $path
    if((Get-FileHash -LiteralPath $path).Hash -ne $item.sha256){throw "Upstream input digest changed for $($item.name)"}
    $entries+=@{request=@{url=('https://fixture.invalid/'+$item.kind);method='GET';headers=@()};response=@{status=200;headers=@(@{name='Content-Type';value=$item.mime},@{name='Content-Security-Policy';value="default-src 'self'"},@{name='X-Content-Type-Options';value='nosniff'});content=@{text=[IO.File]::ReadAllText($path);mimeType=$item.mime}}}
}
$file=Join-Path $folder.FullName reference.har
[IO.File]::WriteAllText($file,(@{log=@{entries=$entries}}|ConvertTo-Json -Depth 10 -Compress),[Text.UTF8Encoding]::new($false))
& $cli --db $db profile quality
if($LASTEXITCODE){throw 'Profile selection failed'}
& $cli --db $db import $file
if($LASTEXITCODE){throw 'Import failed'}
$run=(& $cli --db $db scan 1 | Out-String | ConvertFrom-Json)
if($LASTEXITCODE){throw 'Stored run unavailable'}
$analysis=$run.assets[0].result
if($analysis.incomplete -or $analysis.documents.Count -ne $fixtures.Count -or $analysis.issues.Count -ne 0){throw 'Unexpected parser or negative-control result'}
foreach($item in $fixtures){
    $match=@($analysis.documents|Where-Object {$_.kind -eq $item.kind -and $_.sha256 -eq $item.sha256})
    if($match.Count -ne 1){throw "Body identity mismatch for $($item.name)"}
    Write-Output "PASS $($item.name) · $($item.kind) · verified body digest"
}
