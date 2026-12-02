# What the scripts here share for saying which version is being built. Read in with a dot,
# it gives `Get-NwVersion`.
#
# The version is written in one place, core/Cargo.toml, as the version of the workspace's
# packages: the core is built with it, and so is `nw`. Nothing here has a version of its
# own. A version is three numbers, and a pre-release has more after them, as in
# 1.2.0-beta.1.
#
# Windows counts in numbers only, in two places:
#
# - A program's version, which Windows lists it by: the three numbers.
# - A package's, which the Store goes by. It is four numbers, of which the Store keeps the
#   last for itself and the first may not be 0, and no two packages it is handed may have
#   the same, while whoever has the app is given the highest. A pre-release and the release
#   it comes before have the same three numbers, so the third is made of two things: the
#   third number of the version, times a hundred, and how far along this is. A release is 99.
#   Before it come -alpha.N as N, -beta.N as 30 and N, and -rc.N as 60 and N, with N from 1
#   to 29. So 1.2.0-beta.1 is 1.2.31.0, 1.2.0-rc.2 is 1.2.62.0, 1.2.0 is 1.2.99.0, and
#   1.2.1 is 1.2.199.0: each higher than the one before, as the versions are. A pre-release
#   that is named some other way has no such number, and no package can be made of it.
function Get-NwVersion {
    $manifest = Join-Path $PSScriptRoot '..\core\Cargo.toml'
    $inPackage = $false
    foreach ($line in [IO.File]::ReadAllLines($manifest)) {
        if ($line -match '^\[(.+)\]\s*$') {
            $inPackage = $Matches[1] -eq 'workspace.package'
        } elseif ($inPackage -and $line -match '^version\s*=\s*"([^"]+)"') {
            $text = $Matches[1]
            if ($text -notmatch '^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$') {
                throw "core/Cargo.toml says the version is '$text', which is not three numbers with or without something after them."
            }
            $major = [int]$Matches[1]
            $minor = [int]$Matches[2]
            $patch = [int]$Matches[3]
            $before = $Matches[4]
            # How far along it is, where that can be counted.
            $along = $null
            if (-not $before) {
                $along = 99
            } elseif ($before -match '^(alpha|beta|rc)\.(\d+)$' -and [int]$Matches[2] -ge 1 -and [int]$Matches[2] -le 29) {
                $along = @{ alpha = 0; beta = 30; rc = 60 }[$Matches[1]] + [int]$Matches[2]
            }
            $package = $null
            if ($null -ne $along -and $major -ge 1 -and $major -le 65535 -and $minor -le 65535 -and $patch -le 654) {
                $package = "$major.$minor.$($patch * 100 + $along).0"
            }
            return [pscustomobject]@{
                Text    = $text
                Major   = $major
                Minor   = $minor
                Patch   = $patch
                Numbers = "$major.$minor.$patch"
                # Nothing where a package cannot be numbered for this version.
                Package = $package
            }
        }
    }
    throw 'core/Cargo.toml does not say what the version is.'
}
