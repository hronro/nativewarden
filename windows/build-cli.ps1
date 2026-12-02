# Builds `nw`, the command line, for the app to be handed out with and to be handed out by
# itself. MSBuild runs this before it compiles the app; package.ps1 runs it for the command
# line alone.
#
# It leaves nw.exe in -OutDir, for the platform being built.
#
# `nw` is built with Visual C++'s runtime inside it, which the app is not: the app has the
# runtime beside it, in its folder, and a command line is one file that is put wherever
# its user keeps such things and has to run from there. So this is a build of its own, with
# its own place for what cargo builds, and not the one that builds the core for the app:
# cargo builds everything again when it is told to build another way, and the two would
# take turns throwing each other's work away.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [Parameter(Mandatory = $true)][string]$OutDir
)

$ErrorActionPreference = 'Stop'

# Says what went wrong in the form MSBuild takes for an error of the build, and stops.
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

# Beside where cargo builds the rest, wherever that is.
$built = if ($env:CARGO_TARGET_DIR) { "$($env:CARGO_TARGET_DIR)-cli" } else { Join-Path $core 'target\cli' }

New-Item -ItemType Directory -Force $OutDir | Out-Null
$arguments = @('build', '--package', 'nw-cli', '--bin', 'nw', '--locked', '--target', $target, '--target-dir', $built) + $profileFlag
$flagsBefore = $env:RUSTFLAGS
Push-Location $core
try {
    $env:CARGO_TERM_COLOR = 'never'
    # What is said here takes the place of what core\.cargo\config.toml says to the
    # compiler, so that is said again: see there for why. The second is the runtime.
    $env:RUSTFLAGS = '--cfg windows_raw_dylib -C target-feature=+crt-static'
    # What cargo says, it says on standard error, which is not to stop this script.
    $ErrorActionPreference = 'Continue'
    & cargo @arguments 2>&1 | ForEach-Object { [Console]::Out.WriteLine("$_") }
    $status = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
} finally {
    $env:RUSTFLAGS = $flagsBefore
    Pop-Location
}
if ($status -ne 0) {
    Fail "cargo could not build nw for $target."
}

$program = Join-Path $built "$target\$profile\nw.exe"
if (-not (Test-Path $program)) {
    Fail "nw was built, and is not at $program."
}

# Replaced only when it differs, so that nothing that takes it is made again for nothing.
$copy = Join-Path $OutDir 'nw.exe'
$source = Get-Item $program
$same = (Test-Path $copy) -and ((Get-Item $copy).Length -eq $source.Length) -and
    ((Get-Item $copy).LastWriteTimeUtc -eq $source.LastWriteTimeUtc)
if (-not $same) {
    Copy-Item -LiteralPath $program -Destination $copy -Force
    (Get-Item $copy).LastWriteTimeUtc = $source.LastWriteTimeUtc
}
