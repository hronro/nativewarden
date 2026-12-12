# Helpers for inspecting and installing the Windows App Runtime required by NativeWarden
# (framework-dependent deployment). Dot-source this file on build/test machines:
#
#   . .\runtime.ps1
#   Test-NwRuntime -Platform x64          # returns true if the required runtime is installed
#   Install-NwRuntime -Platform x64       # installs the runtime packages from the restored SDK
#
# End users get the runtime from Windows, the Microsoft Store, or the Inno Setup installer
# (see installer\NativeWarden.iss and installer\runtime.psd1).

# Reads the required Windows App Runtime package name, minimum version, and SDK MSIX path
# from the restored NuGet packages.
function Get-NwRuntime {
    $restored = @(Get-ChildItem (Join-Path $PSScriptRoot 'packages') -Directory -Filter 'Microsoft.WindowsAppSDK.Runtime.*' -ErrorAction SilentlyContinue)
    if ($restored.Count -ne 1) {
        throw "Expected 1 Microsoft.WindowsAppSDK.Runtime.* package under $(Join-Path $PSScriptRoot 'packages'), found $($restored.Count). Restore packages first: msbuild NativeWarden.slnx -t:Restore -p:RestorePackagesConfig=true"
    }
    $says = [xml](Get-Content -LiteralPath (Join-Path $restored[0].FullName 'WindowsAppSDK-VersionInfo.xml') -Raw)
    $named = [regex]::Match((Get-Content -LiteralPath (Join-Path $restored[0].FullName 'build\Microsoft.WindowsAppSDK.AppXReference.props') -Raw),
        '<WinAppSDKPackageName[^>]*>([^<]+)</WinAppSDKPackageName>')
    if (-not $named.Success) { throw 'Could not determine WinAppSDKPackageName from the restored Windows App SDK.' }
    [pscustomobject]@{
        # Package family prefix (e.g., Microsoft.WindowsAppRuntime.2).
        Package    = $named.Groups[1].Value
        MinVersion = [version]$says.WindowsAppSDK.Runtime.Version.DotQuadNumber
        Major      = [int]$says.WindowsAppSDK.Release.Major
        Minor      = [int]$says.WindowsAppSDK.Release.Minor
        Folder     = Join-Path $restored[0].FullName 'tools\MSIX'
    }
}

# Returns true if the current user has a compatible Windows App Runtime installed for $Platform.
# Windows versions older than Windows 11 22H2 (build 22621) also require the DDLM package for
# unpackaged apps; 22H2+ handles dynamic dependencies natively.
function Test-NwRuntime([Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform) {
    $runtime = Get-NwRuntime
    $has = {
        param([string]$Name)
        [bool](Get-AppxPackage -Name $Name | Where-Object { "$($_.Architecture)" -eq $Platform -and [version]"$($_.Version)" -ge $runtime.MinVersion })
    }
    (& $has $runtime.Package) -and ([Environment]::OSVersion.Version.Build -ge 22621 -or (& $has 'Microsoft.WinAppRuntime.DDLM.*'))
}

# Installs the Windows App Runtime MSIX packages from the restored SDK for the current user.
function Install-NwRuntime([Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform) {
    $runtime = Get-NwRuntime
    if (Test-NwRuntime -Platform $Platform) {
        Write-Host "Required Windows App Runtime is already installed: $($runtime.Package) >= $($runtime.MinVersion)."
        return
    }
    $from = Join-Path $runtime.Folder "win10-$($Platform.ToLowerInvariant())"
    # Install the framework package first because the other packages depend on it.
    $packages = @(Get-ChildItem $from -Filter '*.msix' | Sort-Object { $_.Name -ne "$($runtime.Package).msix" }, Name)
    if ($packages.Count -eq 0) { throw "No Windows App Runtime MSIX packages found for $Platform under $from." }
    foreach ($package in $packages) {
        try {
            Add-AppxPackage -Path $package.FullName -ErrorAction Stop
            Write-Host "Installed $($package.Name)."
        } catch {
            # Already having a newer version installed is expected and safe to ignore.
            Write-Host "Skipped $($package.Name): $(("$($_.Exception.Message)" -split "`n")[0])"
        }
    }
    if (-not (Test-NwRuntime -Platform $Platform)) {
        throw "Required Windows App Runtime ($($runtime.Package) $($runtime.MinVersion)) is still not installed."
    }
    Write-Host "Windows App Runtime is now installed: $($runtime.Package) >= $($runtime.MinVersion)."
}
