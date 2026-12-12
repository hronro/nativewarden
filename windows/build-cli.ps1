# Builds the `nw` CLI executable for bundling with the app or standalone distribution.
# Called by MSBuild before compiling the app, and by package.ps1 for standalone CLI zips.
#
# Writes nw.exe into -OutDir for the requested platform.
#
# `nw` statically links the MSVC CRT so it works as a single standalone binary anywhere
# on the user's PATH (unlike the desktop app, which ships the CRT DLLs alongside it).
# Because different RUSTFLAGS invalidate Cargo's cache, this uses a separate target dir
# so CLI and core builds don't overwrite each other's artifacts.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [Parameter(Mandatory = $true)][string]$OutDir
)

$ErrorActionPreference = 'Stop'

# Reports a build error in MSBuild format and exits.
function Fail([string]$message) {
    [Console]::Error.WriteLine("build-cli.ps1 : error : $message")
    exit 1
}

$target = @{ ARM64 = 'aarch64-pc-windows-msvc'; x64 = 'x86_64-pc-windows-msvc' }[$Platform]
$core = (Resolve-Path (Join-Path $PSScriptRoot '..\core')).Path

try {
    . (Join-Path $PSScriptRoot 'rust-env.ps1')
    Use-Rust ($Platform -eq 'ARM64')
} catch {
    Fail $_.Exception.Message
}

if ($Configuration -eq 'Release') {
    $profile = 'release'
    $profileFlag = @('--release')
} else {
    $profile = 'debug'
    $profileFlag = @()
}

# Keep CLI build artifacts separate from the main Cargo target directory.
$built = if ($env:CARGO_TARGET_DIR) { "$($env:CARGO_TARGET_DIR)-cli" } else { Join-Path $core 'target\cli' }

New-Item -ItemType Directory -Force $OutDir | Out-Null
$arguments = @('build', '--package', 'nw-cli', '--bin', 'nw', '--locked', '--target', $target, '--target-dir', $built) + $profileFlag
$flagsBefore = $env:RUSTFLAGS
Push-Location $core
try {
    $env:CARGO_TERM_COLOR = 'never'
    # RUSTFLAGS overrides core\.cargo\config.toml, so re-specify windows_raw_dylib
    # alongside static CRT linking.
    $env:RUSTFLAGS = '--cfg windows_raw_dylib -C target-feature=+crt-static'
    # Cargo writes progress to stderr; don't let PowerShell treat it as a terminating error.
    $ErrorActionPreference = 'Continue'
    & cargo @arguments 2>&1 | ForEach-Object { [Console]::Out.WriteLine("$_") }
    $status = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
} finally {
    $env:RUSTFLAGS = $flagsBefore
    Pop-Location
}
if ($status -ne 0) {
    Fail "cargo failed to build nw for $target."
}

$program = Join-Path $built "$target\$profile\nw.exe"
if (-not (Test-Path $program)) {
    Fail "nw build succeeded, but expected binary was not found at $program."
}

# Only copy when changed so downstream MSBuild steps aren't triggered unnecessarily.
$copy = Join-Path $OutDir 'nw.exe'
$source = Get-Item $program
$same = (Test-Path $copy) -and ((Get-Item $copy).Length -eq $source.Length) -and
    ((Get-Item $copy).LastWriteTimeUtc -eq $source.LastWriteTimeUtc)
if (-not $same) {
    Copy-Item -LiteralPath $program -Destination $copy -Force
    (Get-Item $copy).LastWriteTimeUtc = $source.LastWriteTimeUtc
}
