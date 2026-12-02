# What the scripts here share for saying which version is being built. Read in with a dot,
# it gives `Get-NwVersion`.
#
# The version is written in one place, core/Cargo.toml, as the version of the workspace's
# packages: the core is built with it, and so is `nw`. Nothing here has a version of its
# own. A version is three numbers and nothing more, as in 1.2.0: there are no pre-releases.
# See core/version.sh, which says the same to the scripts of the other systems.
#
# Windows counts in numbers too, so what it is told is what the core says:
#
# - A program's version, which Windows lists it by: the three numbers.
# - A package's, which is four: the three, and a 0. The Microsoft Store keeps the fourth
#   number for itself, and refuses a package whose fourth is not 0. It also takes none whose
#   first is 0, which is to say none before 1.0.0. Each number is at most 65535.
function Get-NwVersion {
    $manifest = Join-Path $PSScriptRoot '..\core\Cargo.toml'
    $inPackage = $false
    foreach ($line in [IO.File]::ReadAllLines($manifest)) {
        if ($line -match '^\[(.+)\]\s*$') {
            $inPackage = $Matches[1] -eq 'workspace.package'
        } elseif ($inPackage -and $line -match '^version\s*=\s*"([^"]*)"') {
            $text = $Matches[1]
            if ($text -notmatch '^(\d+)\.(\d+)\.(\d+)$') {
                throw "core/Cargo.toml says the version is '$text'. A version is three numbers and nothing more, as in 1.2.0."
            }
            $numbers = @([long]$Matches[1], [long]$Matches[2], [long]$Matches[3])
            if ($numbers | Where-Object { $_ -gt 65535 }) {
                throw "core/Cargo.toml says the version is '$text', and Windows counts no number of a version above 65535."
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
    throw 'core/Cargo.toml does not say what the version is.'
}
