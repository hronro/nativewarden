# Reads the workspace version from core/Cargo.toml (the single source of truth for all
# NativeWarden binaries, packages, and installers; see also core/version.sh). Dot-source
# this file and call `Get-NwVersion`.
#
# Expected format: three numeric components (e.g., 1.2.0), each <= 65535.
# - Text:    "1.2.0" (used for Win32 version resources, installers, and archive names)
# - Package: "1.2.0.0" (4-part MSIX version; Microsoft Store requires revision 0 and major >= 1)
function Get-NwVersion {
    $manifest = Join-Path $PSScriptRoot '..\core\Cargo.toml'
    $inPackage = $false
    foreach ($line in [IO.File]::ReadAllLines($manifest)) {
        if ($line -match '^\[(.+)\]\s*$') {
            $inPackage = $Matches[1] -eq 'workspace.package'
        } elseif ($inPackage -and $line -match '^version\s*=\s*"([^"]*)"') {
            $text = $Matches[1]
            if ($text -notmatch '^(\d+)\.(\d+)\.(\d+)$') {
                throw "Invalid version '$text' in core/Cargo.toml. Expected three numeric components, e.g. 1.2.0."
            }
            $numbers = @([long]$Matches[1], [long]$Matches[2], [long]$Matches[3])
            if ($numbers | Where-Object { $_ -gt 65535 }) {
                throw "Version '$text' in core/Cargo.toml exceeds Windows' maximum version component of 65535."
            }
            return [pscustomobject]@{
                Text    = $text
                Major   = [int]$numbers[0]
                Minor   = [int]$numbers[1]
                Patch   = [int]$numbers[2]
                Package = "$text.0"
            }
        }
    }
    throw 'Could not find [workspace.package] version in core/Cargo.toml.'
}
