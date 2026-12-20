[CmdletBinding()]
param(
    [ValidateSet('Zap','Gitleaks','All')][string]$Tool='All',
    [string]$Directory=(Join-Path $env:LOCALAPPDATA 'Fieldglass/OfflineTools'),
    [string]$ArchiveDirectory
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$manifest=Get-Content -Raw (Join-Path $PSScriptRoot '../data/offline-tools.json') | ConvertFrom-Json
$install=New-Item -ItemType Directory -Path $Directory -Force
foreach($package in $manifest) {
    if($Tool -ne 'All' -and (($Tool -eq 'Zap' -and $package.id -eq 'gitleaks') -or ($Tool -eq 'Gitleaks' -and $package.id -ne 'gitleaks'))){continue}
    $target=Join-Path $install.FullName $package.id
    if(Test-Path -LiteralPath $target){throw "Target $($package.id) already exists. Choose a new installation directory to prepare a fresh copy."}
    $scratch=New-Item -ItemType Directory -Path (Join-Path $install.FullName ('acquire-'+[guid]::NewGuid().ToString('N')))
    try {
        $file=if($ArchiveDirectory){
            (Get-Item -LiteralPath (Join-Path $ArchiveDirectory $package.archive)).FullName
        } else {
            $destination=Join-Path $scratch.FullName 'official.zip'
            Invoke-WebRequest -UseBasicParsing -Uri $package.url -OutFile $destination
            $destination
        }
        if((Get-FileHash -LiteralPath $file).Hash -ne $package.sha256){throw "Official archive digest mismatch for $($package.id)"}
        $extract=Join-Path $scratch.FullName 'extract'
        Expand-Archive -LiteralPath $file -DestinationPath $extract
        $source=Join-Path $extract $package.root
        $staging=New-Item -ItemType Directory -Path (Join-Path $scratch.FullName 'verified')
        foreach($expected in $package.files.PSObject.Properties) {
            $from=Join-Path $source $expected.Name
            if((Get-FileHash -LiteralPath $from).Hash -ne $expected.Value){throw "Pinned file digest mismatch for $($package.id)"}
            $dest=Join-Path $staging.FullName $expected.Name
            $null=New-Item -ItemType Directory -Path (Split-Path $dest) -Force
            Copy-Item -LiteralPath $from -Destination $dest
        }
        Move-Item -LiteralPath $staging.FullName -Destination $target
        "Installed verified $($package.id) $($package.version)"
    } finally {
        $owned=[IO.Path]::GetFullPath($scratch.FullName)
        if($owned.StartsWith($install.FullName.TrimEnd('\')+'\acquire-', [StringComparison]::OrdinalIgnoreCase)){
            Remove-Item -LiteralPath $owned -Recurse -Force
        }
    }
}
