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
# - A package's, which is four numbers. The first three are the version's own. The fourth
#   says how far along it is, since a pre-release and the release it comes before have the
#   same three: a release is 9999, and before it come -alpha.N as N, -beta.N as 100 and N,
#   and -rc.N as 1000 and N. So 1.2.3-alpha.1 is 1.2.3.1, 1.2.3-beta.4 is 1.2.3.104,
#   1.2.3-rc.2 is 1.2.3.1002, and 1.5.10 is 1.5.10.9999: each higher than the one before,
#   as the versions are. N is at most 99 for an alpha, 899 for a beta and 8998 for an rc, so
#   that none runs into the next. A pre-release that is named some other way has no such
#   number, and no package can be made of it.
#
#   The Microsoft Store takes no package numbered this way. It keeps the fourth number for
#   itself, and refuses one whose fourth is not 0: "Apps are not allowed to have a Version
#   with a revision number other than zero". A package numbered so installs anywhere else.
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
                $along = 9999
            } elseif ($before -match '^(alpha|beta|rc)\.(\d+)$') {
                $stage = $Matches[1]
                $n = [long]$Matches[2]
                $most = @{ alpha = 99; beta = 899; rc = 8998 }[$stage]
                if ($n -ge 1 -and $n -le $most) {
                    $along = @{ alpha = 0; beta = 100; rc = 1000 }[$stage] + [int]$n
                }
            }
            $package = $null
            if ($null -ne $along -and $major -le 65535 -and $minor -le 65535 -and $patch -le 65535) {
                $package = "$major.$minor.$patch.$along"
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
