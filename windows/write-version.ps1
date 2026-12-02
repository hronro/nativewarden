# Writes the app's version where the app's resources are compiled from: a header with its
# three numbers, and with the whole of it as text. MSBuild runs this before it compiles
# them; it is not meant to be run by hand.
#
# The version is the core's, which is also what `nw --version` says and what a release is
# tagged with. It is written in one place, core/Cargo.toml, and read from there.
param(
    [Parameter(Mandatory = $true)][string]$OutFile
)

$ErrorActionPreference = 'Stop'

function Fail([string]$message) {
    [Console]::Error.WriteLine("write-version.ps1 : error : $message")
    exit 1
}

. (Join-Path $PSScriptRoot 'version.ps1')
try {
    $version = Get-NwVersion
} catch {
    Fail $_.Exception.Message
}

$header = @"
// Made by write-version.ps1 from core/Cargo.toml, at each build. Not kept.
#define NW_VERSION_MAJOR $($version.Major)
#define NW_VERSION_MINOR $($version.Minor)
#define NW_VERSION_PATCH $($version.Patch)
#define NW_VERSION_TEXT "$($version.Text)"

"@

# Written only when it says something else, so that nothing is compiled again for nothing.
New-Item -ItemType Directory -Force (Split-Path -Parent $OutFile) | Out-Null
if (-not (Test-Path $OutFile) -or ([IO.File]::ReadAllText($OutFile) -ne $header)) {
    [IO.File]::WriteAllText($OutFile, $header)
}
