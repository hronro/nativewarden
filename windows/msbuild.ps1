# Finds the native 64-bit MSBuild.exe for this machine (arm64 on ARM64, amd64 on x64).
#
#   $msbuild = & .\msbuild.ps1
#
# Visual Studio installs x86, amd64, and arm64 MSBuild binaries, and naive PATH lookups
# often pick the 32-bit one. On ARM64 hosts, 32-bit MSBuild invokes the 32-bit C++
# compiler, which runs out of 4 GB virtual address space on the WinUI precompiled header
# (errors C3859 / C1076). Returning the host-native 64-bit MSBuild avoids that limit.

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$found = @()
if (Test-Path $vswhere) {
    $found = @(& $vswhere -latest -products * -requires Microsoft.Component.MSBuild -find 'MSBuild\**\MSBuild.exe')
}
# Check the OS architecture from the registry because an x64 shell running on ARM64
# reports PROCESSOR_ARCHITECTURE=AMD64.
$machine = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction SilentlyContinue).PROCESSOR_ARCHITECTURE
$own = if ($machine -eq 'ARM64') { 'arm64' } else { 'amd64' }
$msbuild = $found | Where-Object { $_ -like "*\Bin\$own\MSBuild.exe" } | Select-Object -First 1
if (-not $msbuild) { $msbuild = $found | Where-Object { $_ -like '*\Bin\MSBuild.exe' } | Select-Object -First 1 }
if (-not $msbuild) { $msbuild = $found | Select-Object -First 1 }
if (-not $msbuild) { $msbuild = (Get-Command msbuild -ErrorAction SilentlyContinue).Source }
$msbuild
