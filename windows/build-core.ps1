# Builds the Rust core as a static library for the app, and works out what else the app has to
# link because of it. MSBuild runs this before it compiles the app; it is not meant to be run
# by hand.
#
# It leaves the core in -OutDir, as nativewarden.lib, for the platform being built. -Linked
# is the list of system libraries the project links because of the core, separated by
# semicolons: the build stops if the core has come to need one that is not on it.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [Parameter(Mandatory = $true)][ValidateSet('Debug', 'Release')][string]$Configuration,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$Linked
)

$ErrorActionPreference = 'Stop'

# Says what went wrong in the form MSBuild takes for an error of the build, and stops.
function Fail([string]$message) {
    [Console]::Error.WriteLine("build-core.ps1 : error : $message")
    exit 1
}

$target = @{ ARM64 = 'aarch64-pc-windows-msvc'; x64 = 'x86_64-pc-windows-msvc' }[$Platform]
$core = (Resolve-Path (Join-Path $PSScriptRoot '..\core')).Path

# Visual Studio builds with the PATH it was started with, and cargo lives in the user's home
# directory.
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    $ofTheUser = Join-Path $env:USERPROFILE '.cargo\bin'
    if (Test-Path (Join-Path $ofTheUser 'cargo.exe')) {
        $env:PATH = "$ofTheUser;$env:PATH"
    } else {
        Fail 'cargo was not found. Install Rust from https://rustup.rs and build again.'
    }
}

# One of the core's dependencies assembles its ARM64 code with clang. Visual Studio has it,
# as "C++ Clang tools for Windows", and does not put it on the PATH.
if ($Platform -eq 'ARM64' -and -not (Get-Command clang -ErrorAction SilentlyContinue)) {
    $clang = $null
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path $vswhere) {
        $found = @(& $vswhere -latest -products * -find 'VC\Tools\Llvm\**\clang.exe')
        # The one made for the machine this runs on, if there is one.
        $own = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'ARM64' } else { 'x64' }
        $clang = $found | Where-Object { $_ -like "*\Llvm\$own\bin\clang.exe" } | Select-Object -First 1
        if (-not $clang) { $clang = $found | Select-Object -First 1 }
    }
    if (-not $clang) {
        Fail 'clang was not found, and the core needs it to build for ARM64. Add "C++ Clang tools for Windows" in the Visual Studio Installer and build again.'
    }
    $env:PATH = (Split-Path $clang) + ";$env:PATH"
}

if ($Configuration -eq 'Release') {
    $profile = 'release'
    $profileFlag = @('--release')
} else {
    $profile = 'debug'
    $profileFlag = @()
}

New-Item -ItemType Directory -Force $OutDir | Out-Null
$log = Join-Path $OutDir 'cargo.log'

# `--print native-static-libs` makes the compiler say which system libraries a program that
# links the static library needs. Its answer is held against what the project links, so that
# the list the app links with can never fall behind the core's dependencies.
$arguments = @('rustc', '--package', 'nw-ffi', '--lib', '--locked', '--target', $target) +
    $profileFlag + @('--', '--print', 'native-static-libs')
Push-Location $core
try {
    $env:CARGO_TERM_COLOR = 'never'
    # What cargo says, it says on standard error, which is not to stop this script.
    $ErrorActionPreference = 'Continue'
    & cargo @arguments 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $log |
        ForEach-Object { [Console]::Out.WriteLine($_) }
    $status = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
} finally {
    Pop-Location
}
if ($status -ne 0) {
    Fail "cargo could not build the core for $target."
}

$said = $null
foreach ($line in Get-Content $log) {
    if ($line -match 'native-static-libs: (.*)$') { $said = $Matches[1].Trim() }
}
if (-not $said) {
    Fail 'cargo did not say which system libraries the core needs.'
}

# Cargo builds where it is told to, or under the workspace.
$built = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $core 'target' }
$library = Join-Path $built "$target\$profile\nativewarden.lib"
if (-not (Test-Path $library)) {
    Fail "the core was built, and is not at $library."
}

# The linker is told a list of libraries when the project is read, which is before this
# runs. So the project has the list written down, and what the compiler said is checked
# against it. The C runtime the compiler names is the one the app is built with already.
$has = $Linked.Split(';') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ }
$missing = @($said.Split(' ') | Where-Object { $_ -like '*.lib' -and ($has -notcontains $_.ToLowerInvariant()) })
if ($missing.Count -gt 0) {
    Fail ("the core needs " + ($missing -join ', ') + ", which the app does not link. Add it to NwCoreSystemLibs in NativeWarden.vcxproj.")
}

# The library is replaced only when it differs, so that an unchanged core does not make the
# app link again.
$copy = Join-Path $OutDir 'nativewarden.lib'
$source = Get-Item $library
$same = (Test-Path $copy) -and ((Get-Item $copy).Length -eq $source.Length) -and
    ((Get-Item $copy).LastWriteTimeUtc -eq $source.LastWriteTimeUtc)
if (-not $same) {
    Copy-Item -LiteralPath $library -Destination $copy -Force
    (Get-Item $copy).LastWriteTimeUtc = $source.LastWriteTimeUtc
}
