param(
    [string]$WslDistribution = 'podman-machine-default',
    [switch]$StaticImages
)
$ErrorActionPreference = 'Stop'
$repository = Split-Path -Parent $PSScriptRoot
wsl -d $WslDistribution --cd $repository -- bash scripts/test-containers.sh
if ($LASTEXITCODE -ne 0) { throw "Container tests failed with exit code $LASTEXITCODE" }
if ($StaticImages) {
    wsl -d $WslDistribution --cd $repository -- bash scripts/test-static-images.sh
    if ($LASTEXITCODE -ne 0) { throw "Production image tests failed with exit code $LASTEXITCODE" }
}
