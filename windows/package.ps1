# Makes what the Windows app is handed out as, and `nw` by itself:
#
#   Zip        the app's folder, which runs where it is unpacked
#   Installer  a program that sets the app up for the user who runs it, and takes it away again
#   Package    the app as a package, which is what the Microsoft Store takes
#   Cli        `nw`, the command line, by itself in a zip: one program that runs where it is put
#
#   .\package.ps1 -Platform x64                    # all four, into .\dist
#   .\package.ps1 -Platform ARM64 -Make Zip        # only the app's zip
#
# The app comes with `nw` in every form, so the last is for whoever wants the command line
# and not the app.
#
# The zip and the installer are made of the app as it was built already, so that what is
# handed out is what was tested: build it first (see the README). The package is built here,
# from the same sources, since a package is built as one.
#
# The installer takes Inno Setup 6 (https://jrsoftware.org/isinfo.php), which is looked for
# where it installs itself and on the PATH.
#
# The package is not signed. The Store signs what it hands out, and says what the package is
# to be called and who publishes it: -PackageName, -Publisher and -PublisherDisplayName, from
# the app's page in Partner Center under "Product identity". Without them the package is one
# for trying on one's own machine, which the Store would not take. To install a package
# anywhere it has to be signed by a certificate that machine trusts, whose subject is the
# publisher: see the README.
# Everything is said by name: a word that is not named is a mistake, and not a place to put
# what is made.
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Zip', 'Installer', 'Package', 'Cli')][string[]]$Make = @('Zip', 'Installer', 'Package', 'Cli'),
    [string]$OutDir = (Join-Path $PSScriptRoot 'dist'),
    [string]$PackageName = 'NativeWarden.Development',
    [string]$Publisher = 'CN=NativeWarden Development',
    [string]$PublisherDisplayName = 'the nativewarden contributors'
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'version.ps1')
$version = Get-NwVersion
$arch = $Platform.ToLowerInvariant()
$name = "NativeWarden-$($version.Text)-windows-$arch"
$scratch = Join-Path $PSScriptRoot "build\package\$Platform"

New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
if (Test-Path $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force }
New-Item -ItemType Directory -Force $scratch | Out-Null

# The app's folder as it is handed out: what was built, without what only whoever builds it
# has a use for, and with the licence it is handed out under.
function New-Folder {
    $built = Join-Path $PSScriptRoot "$Platform\Release\NativeWarden"
    if (-not (Test-Path (Join-Path $built 'NativeWarden.exe'))) {
        throw "The app is not built for $Platform. Build it first: msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=$Platform"
    }
    $folder = Join-Path $scratch 'NativeWarden'
    New-Item -ItemType Directory -Force $folder | Out-Null
    $left = '.pdb', '.lib', '.exp', '.log', '.ilk'
    foreach ($file in Get-ChildItem $built -Recurse -File) {
        if ($left -contains $file.Extension.ToLowerInvariant()) { continue }
        $to = Join-Path $folder $file.FullName.Substring($built.Length + 1)
        New-Item -ItemType Directory -Force (Split-Path -Parent $to) | Out-Null
        Copy-Item -LiteralPath $file.FullName -Destination $to
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '..\LICENSE') -Destination (Join-Path $folder 'LICENSE.txt')
    $folder
}

function Find-Program([string]$Called, [string[]]$Places) {
    $onPath = Get-Command $Called -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    foreach ($place in $Places) {
        if ($place -and (Test-Path $place)) { return $place }
    }
    $null
}

$made = @()
$folder = $null
if ($Make -contains 'Zip' -or $Make -contains 'Installer') {
    $folder = New-Folder
}

if ($Make -contains 'Zip') {
    $zip = Join-Path $OutDir "$name.zip"
    if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force }
    # The folder itself is in the zip, so that unpacking it anywhere leaves one folder.
    # Each file is put in by name, with the strokes a zip has between folders: what
    # Windows' own PowerShell has for zipping a folder writes them the way Windows writes
    # paths, which is not how a zip has them, and other systems then unpack one folder's
    # worth of files with strokes in their names.
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in Get-ChildItem $folder -Recurse -File | Sort-Object FullName) {
            $inZip = 'NativeWarden/' + ($file.FullName.Substring($folder.Length + 1) -replace '\\', '/')
            [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $inZip, [IO.Compression.CompressionLevel]::Optimal) | Out-Null
        }
    } finally {
        $archive.Dispose()
    }
    $made += $zip
}

if ($Make -contains 'Cli') {
    # The same nw.exe the app was built with, where the app was built, and built here
    # where it was not.
    $program = Join-Path $PSScriptRoot "build\cli\$Platform\Release\nw.exe"
    if (-not (Test-Path $program)) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build-cli.ps1') `
            -Platform $Platform -Configuration Release -OutDir (Split-Path -Parent $program)
        if ($LASTEXITCODE -ne 0) { throw 'nw could not be built.' }
    }
    $zip = Join-Path $OutDir "nw-$($version.Text)-windows-$arch.zip"
    if (Test-Path $zip) { Remove-Item -LiteralPath $zip -Force }
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        $level = [IO.Compression.CompressionLevel]::Optimal
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $program, 'nw.exe', $level) | Out-Null
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, (Join-Path $PSScriptRoot '..\LICENSE'), 'LICENSE.txt', $level) | Out-Null
    } finally {
        $archive.Dispose()
    }
    $made += $zip
}

if ($Make -contains 'Installer') {
    $compiler = Find-Program 'ISCC.exe' @(
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'))
    if (-not $compiler) {
        throw 'Inno Setup 6 was not found, which makes the installer. Install it from https://jrsoftware.org/isinfo.php, or leave the installer out with -Make Zip, Package.'
    }
    & $compiler /Qp "/DAppVersion=$($version.Text)" "/DAppNumbers=$($version.Numbers)" "/DArch=$arch" `
        "/DSourceDir=$folder" "/DOutputDir=$OutDir" "/DOutputName=$name-setup" `
        (Join-Path $PSScriptRoot 'installer\NativeWarden.iss')
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup could not make the installer (exit code $LASTEXITCODE)." }
    $made += Join-Path $OutDir "$name-setup.exe"
}

if ($Make -contains 'Package') {
    # The manifest, with what this package is: its name and its publisher, and its version.
    # A package's version is four numbers, and the Store keeps the fourth for itself.
    $manifest = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'NativeWarden\Package.appxmanifest'))
    $escape = { param($text) [Security.SecurityElement]::Escape($text) }
    if (-not $version.Package) {
        throw "No package can be numbered for version $($version.Text). A package's version is numbers only, and a pre-release has one only where it is named -alpha.N, -beta.N or -rc.N: see version.ps1."
    }
    $identity = '<Identity Name="{0}" Publisher="{1}" Version="{2}" />' -f (& $escape $PackageName), (& $escape $Publisher), $version.Package
    $written = [regex]::Replace($manifest, '<Identity [^>]*/>', { $identity }, 'Singleline')
    $written = [regex]::Replace($written, '<PublisherDisplayName>[^<]*</PublisherDisplayName>',
        { '<PublisherDisplayName>' + (& $escape $PublisherDisplayName) + '</PublisherDisplayName>' })
    if ($written -notlike "*$identity*") { throw 'The manifest has no Identity to write the package''s name into.' }
    $manifestFile = Join-Path $scratch 'Package.appxmanifest'
    [IO.File]::WriteAllText($manifestFile, $written, (New-Object Text.UTF8Encoding $false))

    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $msbuild = $null
    if (Test-Path $vswhere) {
        $found = @(& $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe')
        # The one made for the machine this runs on, where there is one.
        if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
            $msbuild = $found | Where-Object { $_ -like '*\arm64\MSBuild.exe' } | Select-Object -First 1
        }
        if (-not $msbuild) { $msbuild = $found | Where-Object { $_ -like '*\Bin\MSBuild.exe' } | Select-Object -First 1 }
        if (-not $msbuild) { $msbuild = $found | Select-Object -First 1 }
    }
    if (-not $msbuild) { $msbuild = (Get-Command msbuild -ErrorAction SilentlyContinue).Source }
    if (-not $msbuild) { throw 'MSBuild was not found, which builds the package. It comes with Visual Studio.' }

    $packages = Join-Path $scratch 'msix\'
    Push-Location $PSScriptRoot
    try {
        & $msbuild NativeWarden.slnx -p:Configuration=Release "-p:Platform=$Platform" -p:NwPackaged=true `
            "-p:NwAppxManifest=$manifestFile" -p:GenerateAppxPackageOnBuild=true -p:AppxPackageSigningEnabled=false `
            -p:AppxBundle=Never -p:UapAppxPackageBuildMode=SideloadOnly "-p:AppxPackageDir=$packages" `
            -m -nologo -v:minimal
        if ($LASTEXITCODE -ne 0) { throw "The package could not be built (exit code $LASTEXITCODE)." }
    } finally {
        Pop-Location
    }
    $built = @(Get-ChildItem $packages -Recurse -Filter '*.msix')
    if ($built.Count -ne 1) { throw "The build left $($built.Count) packages where one was expected, under $packages." }
    $package = Join-Path $OutDir "$name.msix"
    Copy-Item -LiteralPath $built[0].FullName -Destination $package -Force
    $made += $package
    # Said every time, since it is so every time, as packages are numbered: see version.ps1.
    Write-Warning "The Microsoft Store refuses a package whose fourth number is not 0, and this one is $($version.Package). It installs anywhere else."
}

foreach ($file in $made) {
    if (-not (Test-Path $file)) { throw "$file was to be made and is not there." }
    $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    '{0}  {1}  {2:N1} MB' -f $digest, (Split-Path -Leaf $file), ((Get-Item -LiteralPath $file).Length / 1MB)
}
