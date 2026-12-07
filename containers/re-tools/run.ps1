# Thin wrapper around `docker run` for the RE tools image (Windows, Docker Desktop or WSL backend).
# See docs/CONTAINER_WORKFLOW.md. Same flags as run.sh.
#
#   containers\re-tools\run.ps1 [-Build] [-Out DIR] [-Input FILE[,FILE...]] [COMMAND...]
#
#   -Build    build the image first (repo passed as a named build context)
#   -Out      read-write output mount at /out (default <repo>\artifacts\container-out)
#   -Input    extra read-only mounts at /in/<name>; never added by default
#   COMMAND   run inside the container (default: bash)
#
# The repo is mounted read-only at /work. No /dev mount, no --privileged, no host network.
param(
    [switch]$Build,
    [string]$Out = "",
    [string[]]$Input = @(),
    [string]$Image = "bionz-re-tools",
    [string]$Docker = "docker",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Command = @()
)

$ErrorActionPreference = "Stop"

$ScriptDir = $PSScriptRoot
$Repo = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
if (-not $Out) {
    $Out = Join-Path $Repo "artifacts\container-out"
}

if ($Build) {
    & $Docker build --build-context "repo=$Repo" -t $Image $ScriptDir
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$OutAbs = (Resolve-Path $Out).Path

$RunArgs = @(
    "run", "--rm",
    "--security-opt", "no-new-privileges:true",
    "-e", "HOME=/tmp",
    "-v", "${Repo}:/work:ro",
    "-v", "${OutAbs}:/out",
    "-w", "/work"
)

foreach ($file in $Input) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        Write-Error "run.ps1: input is not a file: $file"
        exit 2
    }
    $abs = (Resolve-Path -LiteralPath $file).Path
    # A leading drive letter (C:\...) is part of the path; any other ':' or ',' would break -v parsing.
    if (($abs -replace '^[A-Za-z]:', '') -match "[:,]") {
        Write-Error "run.ps1: input path may not contain ':' or ',': $abs"
        exit 2
    }
    $RunArgs += @("-v", "${abs}:/in/$(Split-Path -Leaf $abs):ro")
}

if ($Command.Count -eq 0) {
    $Command = @("bash")
}

& $Docker @RunArgs $Image @Command
exit $LASTEXITCODE
