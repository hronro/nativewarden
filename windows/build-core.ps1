# Builds the Rust core static library for the Windows app and verifies its required
# Windows system libraries against the MSBuild project. Invoked automatically by MSBuild.
#
# Outputs nativewarden.lib into -OutDir for the requested platform. -Linked is the
# semicolon-separated list of system libraries linked by NativeWarden.vcxproj; the build
# fails if the Rust core requires any library missing from that list.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [Parameter(Mandatory = $true)][ValidateSet('Debug', 'Release')][string]$Configuration,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$Linked
)

$ErrorActionPreference = 'Stop'

# Reports a build error in MSBuild format and exits.
function Fail([string]$message) {
    [Console]::Error.WriteLine("build-core.ps1 : error : $message")
    exit 1
}

$target = @{ ARM64 = 'aarch64-pc-windows-msvc'; x64 = 'x86_64-pc-windows-msvc' }[$Platform]
$core = (Resolve-Path (Join-Path $PSScriptRoot '..\core')).Path

# Locate cargo (and clang for ARM64 builds).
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

New-Item -ItemType Directory -Force $OutDir | Out-Null
$log = Join-Path $OutDir 'cargo.log'

# Ask rustc for the required native static libraries so we can check them against
# NativeWarden.vcxproj and catch missing linker dependencies early.
$arguments = @('rustc', '--package', 'nw-ffi', '--lib', '--locked', '--target', $target) +
    $profileFlag + @('--', '--print', 'native-static-libs')
Push-Location $core
try {
    $env:CARGO_TERM_COLOR = 'never'
    # Cargo writes progress to stderr; don't let PowerShell treat it as a terminating error.
    $ErrorActionPreference = 'Continue'
    & cargo @arguments 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $log |
        ForEach-Object { [Console]::Out.WriteLine($_) }
    $status = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
} finally {
    Pop-Location
}
if ($status -ne 0) {
    Fail "cargo failed to build the core for $target."
}

$said = $null
foreach ($line in Get-Content $log) {
    if ($line -match 'native-static-libs: (.*)$') { $said = $Matches[1].Trim() }
}
if (-not $said) {
    Fail 'cargo did not print native-static-libs for the core.'
}

# Respect CARGO_TARGET_DIR if set, otherwise use the workspace target directory.
$built = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $core 'target' }
$library = Join-Path $built "$target\$profile\nativewarden.lib"
if (-not (Test-Path $library)) {
    Fail "core build succeeded, but expected library was not found at $library."
}

# MSBuild reads linker inputs before pre-build scripts run, so verify rustc's reported
# libraries against the list already configured in NativeWarden.vcxproj.
$has = $Linked.Split(';') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ }
$missing = @($said.Split(' ') | Where-Object { $_ -like '*.lib' -and ($has -notcontains $_.ToLowerInvariant()) })
if ($missing.Count -gt 0) {
    Fail ("the core requires " + ($missing -join ', ') + ", which the app does not link. Add it to NwCoreSystemLibs in NativeWarden.vcxproj.")
}

# Only copy when changed so an unchanged core doesn't force an unnecessary relink.
$copy = Join-Path $OutDir 'nativewarden.lib'
$source = Get-Item $library
$same = (Test-Path $copy) -and ((Get-Item $copy).Length -eq $source.Length) -and
    ((Get-Item $copy).LastWriteTimeUtc -eq $source.LastWriteTimeUtc)
if (-not $same) {
    Copy-Item -LiteralPath $library -Destination $copy -Force
    (Get-Item $copy).LastWriteTimeUtc = $source.LastWriteTimeUtc
}
