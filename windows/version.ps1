# What the scripts here share for saying which version is being built. Read in with a dot,
# it gives `Get-NwVersion`.
#
# The version is written in one place, core/Cargo.toml, as the version of the workspace's
# packages. A version is three numbers, and a pre-release has more after them, as in
# 1.2.0-beta.1. Windows counts a program's version in numbers only, so the numbers are
# given by themselves as well as the whole text.
function Get-NwVersion {
    $manifest = Join-Path $PSScriptRoot '..\core\Cargo.toml'
    $inPackage = $false
    foreach ($line in [IO.File]::ReadAllLines($manifest)) {
        if ($line -match '^\[(.+)\]\s*$') {
            $inPackage = $Matches[1] -eq 'workspace.package'
        } elseif ($inPackage -and $line -match '^version\s*=\s*"([^"]+)"') {
            $text = $Matches[1]
            if ($text -notmatch '^(\d+)\.(\d+)\.(\d+)([-+].*)?$') {
                throw "core/Cargo.toml says the version is '$text', which is not three numbers with or without something after them."
            }
            return [pscustomobject]@{
                Text    = $text
                Major   = [int]$Matches[1]
                Minor   = [int]$Matches[2]
                Patch   = [int]$Matches[3]
                Numbers = "$($Matches[1]).$($Matches[2]).$($Matches[3])"
            }
        }
    }
    throw 'core/Cargo.toml does not say what the version is.'
}
