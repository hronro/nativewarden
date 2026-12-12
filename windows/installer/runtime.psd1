# Pinned Microsoft Windows App Runtime installer fetched and run by NativeWarden's installer on
# machines that do not yet have the runtime installed. The release must match the major.minor
# version built against (and be at least as new), and the installer verifies the SHA-256 checksum
# before executing it.
#
# Download URLs follow:
# https://aka.ms/windowsappsdk/<major>.<minor>/<release>/windowsappruntimeinstall-<x64|arm64>.exe
# To update: download both installers, verify Microsoft's signature with Get-AuthenticodeSignature,
# and update the release number and SHA-256 hashes (Get-FileHash -Algorithm SHA256) below.
@{
    Release = '2.7.2'
    Sha256  = @{
        x64   = '868f590fb7c3d714f00de4131b2c2b7108147fe3f52e4c6cb00a343918305f4f'
        arm64 = '84bc06b877b72ff94cd3c8ab9b6864258cfc7d30a27989d47df712a27cd3d7d5'
    }
}
