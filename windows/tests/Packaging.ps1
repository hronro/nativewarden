# End-to-end verification of Windows distribution artifacts: Inno Setup installer (install,
# upgrade over running app, uninstall), MSIX package (sign, install, run, uninstall), and
# standalone `nw` CLI zip.
#
#   .\Packaging.ps1 -Platform x64 -Dist ..\dist                  # test all artifacts
#   .\Packaging.ps1 -Platform x64 -Dist ..\dist -Try Installer   # test installer only
#
# Installs and uninstalls NativeWarden for the current user, so it refuses to run if the
# app is already installed. Requires an interactive desktop session.
#
# Note: The installer may install the shared Windows App Runtime if absent; like the
# uninstaller, this script leaves the runtime installed afterward.
#
# For MSIX testing without -SignedPackage, creates a temporary self-signed certificate in
# LocalMachine\TrustedPeople (requires administrator privileges) and removes it afterward.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [Parameter(Mandatory = $true)][string]$Dist,
    [ValidateSet('Installer', 'Package', 'Cli')][string[]]$Try = @('Installer', 'Package', 'Cli'),
    [string]$SignedPackage,
    # Profile root for MSIX tests (kept outside AppData because MSIX virtualizes AppData).
    [string]$Profiles = $(if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { Join-Path $env:SystemDrive 'nw-test-profiles' })
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\version.ps1')
. (Join-Path $PSScriptRoot '..\runtime.ps1')

$version = Get-NwVersion
$arch = $Platform.ToLowerInvariant()
$name = "NativeWarden-$($version.Text)-windows-$arch"
$Dist = (Resolve-Path $Dist).Path

function Assert-True($Condition, [string]$Message) {
    if (-not $Condition) { throw "Assertion failed: $Message." }
}
function Assert-Equal($Actual, $Expected, [string]$What) {
    if ($Actual -ne $Expected) { throw "$What was '$Actual', expected '$Expected'." }
}
function Wait-Until([string]$What, [scriptblock]$Is, [int]$Seconds = 30) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Is)) {
        if ((Get-Date) -gt $deadline) { throw "Timed out after $Seconds s waiting for $What." }
        Start-Sleep -Milliseconds 300
    }
}
function Step([string]$What) {
    $script:Step = $What
    Write-Host "- $What"
}

# Runs Offline.ps1 against an installed or packaged NativeWarden executable.
function Test-App([string]$App, [string]$ProfilesIn) {
    $before = $env:NW_TEST_APP, $env:NW_TEST_PROFILES, $env:NW_RENDER_DIR
    try {
        $env:NW_TEST_APP = $App
        $env:NW_TEST_PROFILES = $ProfilesIn
        $env:NW_RENDER_DIR = $null
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Offline.ps1') -Platform $Platform |
            ForEach-Object { Write-Host "    $_" }
        if ($LASTEXITCODE -ne 0) { throw "Offline.ps1 failed against $App." }
    } finally {
        $env:NW_TEST_APP, $env:NW_TEST_PROFILES, $env:NW_RENDER_DIR = $before
    }
}

# Reads the current user's PATH entries from the registry without expanding variables.
function Get-UserPath {
    $kept = (Get-Item 'HKCU:\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    @($kept.Split(';') | Where-Object { $_ })
}

# Runs `nw` with $Arguments and returns combined output and exit code.
function Invoke-Nw([string]$Program, [string[]]$Arguments) {
    $said = & $Program @Arguments 2>&1 | ForEach-Object { "$_" }
    [pscustomobject]@{ Said = ($said -join "`n"); Ended = $LASTEXITCODE }
}

# MARK: Standalone CLI

function Test-Cli {
    $zip = Join-Path $Dist "nw-$($version.Text)-windows-$arch.zip"
    Assert-True (Test-Path $zip) "CLI zip exists at $zip"
    $unpacked = Join-Path ([IO.Path]::GetTempPath()) "nw-test-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    $profile = "$unpacked-profile"
    try {
        Step 'extracting standalone CLI zip'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $unpacked)
        Assert-Equal ((Get-ChildItem $unpacked -Recurse -File | ForEach-Object { $_.Name } | Sort-Object) -join ', ') 'LICENSE.txt, nw.exe' 'CLI zip contents'
        $nw = Join-Path $unpacked 'nw.exe'
        $ran = Invoke-Nw $nw @('--version')
        Assert-Equal $ran.Said "nw $($version.Text)" 'CLI --version output'

        Step 'running standalone nw.exe on an isolated profile'
        New-Item -ItemType Directory -Force $profile | Out-Null
        $env:NW_DATA_DIR = $profile
        try {
            $ran = Invoke-Nw $nw @('status', '--no-prompt')
            Assert-Equal $ran.Ended 0 "nw status exit code (output: $($ran.Said))"
            Assert-True ($ran.Said -like '*not logged in*') "nw status reports logged out: $($ran.Said)"
        } finally {
            Invoke-Nw $nw @('agent', 'stop', '--no-prompt') | Out-Null
            $env:NW_DATA_DIR = $null
        }
    } finally {
        Start-Sleep -Milliseconds 500
        Remove-Item -LiteralPath $unpacked -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $profile -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# MARK: Installer

function Test-Installer {
    $setup = Join-Path $Dist "$name-setup.exe"
    Assert-True (Test-Path $setup) "installer exists at $setup"
    $folder = Join-Path $env:LOCALAPPDATA 'Programs\NativeWarden'
    $exe = Join-Path $folder 'NativeWarden.exe'
    $shortcut = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\NativeWarden.lnk'
    $listed = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{6F0B8A51-6B2B-4E0E-9C55-3D0B6E4E7F21}_is1'
    $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $approved = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
    if ((Test-Path $folder) -or (Test-Path $listed)) {
        throw "NativeWarden is already installed at $folder. Uninstall it first so this test does not overwrite an existing installation."
    }
    # Preserve any pre-existing Run entry pointing to another copy of NativeWarden.
    $entered = (Get-ItemProperty $run -ErrorAction SilentlyContinue).NativeWarden
    # Record user PATH to verify clean removal on uninstall.
    $pathBefore = (Get-UserPath) -join ';'
    $bin = Join-Path $folder 'bin'
    $log = Join-Path ([IO.Path]::GetTempPath()) "nw-setup-$([Guid]::NewGuid().ToString('N').Substring(0, 8)).log"
    try {
        Step 'running silent install'
        $hadRuntime = Test-NwRuntime -Platform $Platform
        if ($hadRuntime) {
            Write-Host '  (Windows App Runtime is already installed; installer will skip download)'
        } else {
            Write-Host '  (Windows App Runtime is missing; installer will download it from Microsoft)'
        }
        $ran = Start-Process -FilePath $setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$log`"" -Wait -PassThru
        if ($ran.ExitCode -ne 0 -and (Test-Path $log)) {
            Get-Content -LiteralPath $log | Select-Object -Last 30 | ForEach-Object { Write-Host "    $_" }
        }
        Assert-Equal $ran.ExitCode 0 'Installer exit code'
        Assert-True (Test-Path $exe) "installed executable exists at $exe"
        Assert-True (Test-NwRuntime -Platform $Platform) 'required Windows App Runtime is installed'
        $carried = @(Get-ChildItem $folder -Recurse -File | Where-Object { $_.Name -in 'Microsoft.WindowsAppRuntime.dll', 'Microsoft.ui.xaml.dll', 'Microsoft.UI.Xaml.Controls.dll' })
        Assert-True ($carried.Count -eq 0) "no Windows App Runtime DLLs bundled: $(($carried | ForEach-Object { $_.Name }) -join ', ')"
        Write-Host "  installed folder: $(@(Get-ChildItem $folder -Recurse -File).Count) files, $([math]::Round((Get-ChildItem $folder -Recurse -File | Measure-Object Length -Sum).Sum / 1MB, 1)) MB"
        Assert-True (Test-Path (Join-Path $folder 'LICENSE.txt')) 'LICENSE.txt is installed'
        Assert-Equal (Get-Item $exe).VersionInfo.ProductVersion $version.Text 'Installed executable version'
        Assert-True (Test-Path $shortcut) 'Start menu shortcut exists'
        $points = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut).TargetPath
        Assert-Equal $points $exe 'Start menu shortcut target'
        $says = Get-ItemProperty $listed
        Assert-Equal $says.DisplayName 'NativeWarden' 'Uninstall registry DisplayName'
        Assert-Equal $says.DisplayVersion $version.Text 'Uninstall registry DisplayVersion'
        Assert-True (-not (Get-ChildItem $folder -Recurse -Include *.pdb, *.lib, *.exp)) 'no debug/linker artifacts installed'
        # Verify bundled nw.exe and user PATH registration.
        $ran = Invoke-Nw (Join-Path $bin 'nw.exe') @('--version')
        Assert-Equal $ran.Said "nw $($version.Text)" 'Installed nw.exe --version'
        Assert-True ((Get-UserPath) -contains $bin) "user PATH includes $bin"
        Assert-Equal (@(Get-UserPath | Where-Object { $_ -eq $bin }).Count) 1 'bin directory appears once in user PATH'

        Step 'running offline UI tests against installed app'
        Test-App $exe $null

        Step 'reinstalling over a running instance'
        $profile = Join-Path ([IO.Path]::GetTempPath()) "nw-test-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
        New-Item -ItemType Directory -Force $profile | Out-Null
        [IO.File]::WriteAllText((Join-Path $profile 'settings.json'), '{"status_icon": true}')
        $env:NW_DATA_DIR = $profile
        try {
            $running = Start-Process -FilePath $exe -PassThru
            Wait-Until 'app window' { $running.Refresh(); $running.MainWindowHandle -ne 0 } 60
            $ran = Start-Process -FilePath $setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru
            Assert-Equal $ran.ExitCode 0 'Reinstall exit code over running app'
            Assert-True ($running.WaitForExit(20000)) 'running app was closed before reinstall'
            Assert-Equal (@(Get-UserPath | Where-Object { $_ -eq $bin }).Count) 1 'bin directory still appears once in user PATH after reinstall'
        } finally {
            if ($running -and -not $running.HasExited) { Stop-Process -Id $running.Id -Force }
            $env:NW_DATA_DIR = $null
            Remove-Item -LiteralPath $profile -Recurse -Force -ErrorAction SilentlyContinue
        }

        Step 'uninstalling app and verifying startup cleanup'
        # Simulate a startup entry created by this installed copy (skip if another copy owns it).
        if (-not $entered) {
            Set-ItemProperty $run -Name NativeWarden -Value "`"$exe`" --at-sign-in"
            New-Item $approved -Force | Out-Null
            Set-ItemProperty $approved -Name NativeWarden -Value ([byte[]](2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) -Type Binary
        }
        $remover = Join-Path $folder 'unins000.exe'
        Assert-True (Test-Path $remover) 'uninstaller exists'
        Start-Process -FilePath $remover -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait
        Wait-Until 'install directory removed' { -not (Test-Path $folder) } 60
        Assert-True (-not (Test-Path $shortcut)) 'Start menu shortcut removed'
        Assert-True (-not (Test-Path $listed)) 'Uninstall registry key removed'
        Assert-Equal ((Get-UserPath) -join ';') $pathBefore 'User PATH restored to original value'
        if (-not $entered) {
            Assert-True (-not (Get-ItemProperty $run -ErrorAction SilentlyContinue).NativeWarden) 'startup Run entry removed'
            Assert-True (-not (Get-ItemProperty $approved -ErrorAction SilentlyContinue).NativeWarden) 'StartupApproved entry removed'
        } else {
            Assert-Equal (Get-ItemProperty $run).NativeWarden $entered 'Pre-existing Run entry for another copy preserved'
        }
    } finally {
        # Ensure clean machine state even if an assertion failed mid-test.
        $remover = Join-Path $folder 'unins000.exe'
        if (Test-Path $remover) {
            Start-Process -FilePath $remover -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait
            Start-Sleep -Seconds 5
        }
        if (-not $entered) {
            Remove-ItemProperty $run -Name NativeWarden -ErrorAction SilentlyContinue
            Remove-ItemProperty $approved -Name NativeWarden -ErrorAction SilentlyContinue
        }
        if ((Get-UserPath) -contains $bin) {
            Set-ItemProperty 'HKCU:\Environment' -Name Path -Value ((Get-UserPath | Where-Object { $_ -ne $bin }) -join ';') -Type ExpandString
        }
        Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
    }
}

# MARK: MSIX package

# The package must let its browser registrations reach the real registry (desktop6 turns
# registry write virtualization off) and must not declare Windows 11's per-key exclusions,
# which make Windows create keys for browsers the user does not have.
function Test-PackageManifest {
    Step 'checking the package manifest lets browser registrations through'
    $manifest = [xml][IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\NativeWarden\Package.appxmanifest'))
    $spaces = New-Object Xml.XmlNamespaceManager $manifest.NameTable
    $spaces.AddNamespace('m', 'http://schemas.microsoft.com/appx/manifest/foundation/windows10')
    $spaces.AddNamespace('d6', 'http://schemas.microsoft.com/appx/manifest/desktop/windows10/6')
    $spaces.AddNamespace('r', 'http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities')
    $off = $manifest.SelectSingleNode('//m:Properties/d6:RegistryWriteVirtualization', $spaces)
    Assert-Equal "$($off.InnerText)".Trim() 'disabled' 'desktop6:RegistryWriteVirtualization'
    Assert-True ($manifest.SelectSingleNode("//m:Capabilities/r:Capability[@Name='unvirtualizedResources']", $spaces)) 'package declares unvirtualizedResources'
    Assert-Equal $manifest.SelectNodes("//*[local-name()='ExcludedKey']").Count 0 'Per-key registry exclusions the package declares'
}

# Turns on browser integration in the installed package's default profile and checks, from this
# unpackaged process, what a browser would see: real registry keys, manifests it can read, and
# the package's own `nw.exe` alias answering as the browser's helper. Puts back whatever the
# registry held before, since another NativeWarden on this PC registers the same keys.
function Test-PackagedBrowsers($Installed, [string]$Nw) {
    Step 'testing browser registration from the package'
    # `nw` warns on standard error (such as about a plain HTTP test server), which Windows
    # PowerShell would otherwise turn into an error here.
    $ErrorActionPreference = 'Continue'
    $browserKeys = 'Software\Google\Chrome', 'Software\Chromium', 'Software\Microsoft\Edge',
        'Software\BraveSoftware\Brave-Browser', 'Software\Vivaldi', 'Software\Mozilla'
    $hostKeys = $browserKeys | ForEach-Object { "HKCU:\$_\NativeMessagingHosts\app.nativewarden" }
    $before = @{}
    foreach ($key in $hostKeys) {
        if (Test-Path $key) { $before[$key] = (Get-Item $key).GetValue('') }
    }
    $absent = -not (Test-Path $script:StandIn)
    $env:NW_DATA_DIR = $null
    $alias = Join-Path $env:LOCALAPPDATA "Microsoft\WindowsApps\$($Installed.PackageFamilyName)\nw.exe"
    try {
        $ran = $env:NW_TEST_PLAIN_PASSWORD | & $Nw login --no-prompt --server $env:NW_TEST_SERVER --email $env:NW_TEST_PLAIN_EMAIL --password-stdin --allow-unencrypted 2>&1
        Assert-Equal $LASTEXITCODE 0 "packaged nw login exit code (output: $ran)"
        # The package's processes, including the agent tidying up with integration off, must
        # leave a browser that is not installed alone entirely.
        if ($absent) {
            Assert-True (-not (Test-Path $script:StandIn)) "a browser that is not installed gets no registry key from the package ($($script:StandIn))"
            # A browser whose NativeMessagingHosts key does not exist yet shows that the
            # package can create it; Vivaldi stands in. Test-Package removes it once the
            # package is gone, so nothing of the package can touch it again.
            New-Item $script:StandIn -Force | Out-Null
            $script:MadeStandIn = $true
        }
        $ran = Invoke-Nw $Nw @('browser', 'on', '--no-prompt')
        Assert-Equal $ran.Ended 0 "packaged nw browser on exit code (output: $($ran.Said))"
        $stands = (& $Nw browser --json --no-prompt 2>$null) -join "`n" | ConvertFrom-Json
        Assert-Equal $stands.enabled $true 'browser integration enabled'
        Assert-Equal $stands.reachable $true 'default package profile registers with browsers'
        Assert-Equal $stands.program $alias 'Program registered for browsers'
        Assert-True (Test-Path $alias) "package's own nw.exe alias exists at $alias"
        Assert-True (@($stands.told) -contains 'Vivaldi') "browsers registered: $(@($stands.told) -join ', ')"
        $localState = Join-Path $env:LOCALAPPDATA "Packages\$($Installed.PackageFamilyName)\LocalState"
        foreach ($told in @($stands.told)) {
            $key = $hostKeys[[array]::IndexOf(@('Chrome', 'Chromium', 'Edge', 'Brave', 'Vivaldi', 'Firefox'), $told)]
            Assert-True (Test-Path $key) "$told registration is in the real registry ($key)"
            $file = (Get-Item $key).GetValue('')
            Assert-True ($file -like "$localState\*") "$told manifest is in the package's LocalState: $file"
            $said = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
            Assert-Equal $said.path $alias "$told manifest's program"
        }

        # Start the helper the way a browser does and ask for logins, as the extension would.
        $ask = {
            param([string]$Program)
            $start = New-Object Diagnostics.ProcessStartInfo $Program, 'chrome-extension://fiecdogjilgghmpnbkkjfobbdhokkkim/'
            $start.UseShellExecute = $false
            $start.RedirectStandardInput = $true
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
            $helper = [Diagnostics.Process]::Start($start)
            $message = [Text.Encoding]::UTF8.GetBytes('{"protocol":2,"ask":"logins","page":"https://example.com/login"}')
            $helper.StandardInput.BaseStream.Write([BitConverter]::GetBytes([uint32]$message.Length), 0, 4)
            $helper.StandardInput.BaseStream.Write($message, 0, $message.Length)
            $helper.StandardInput.Close()
            $out = New-Object IO.MemoryStream
            $helper.StandardOutput.BaseStream.CopyTo($out)
            if (-not $helper.WaitForExit(20000)) { $helper.Kill(); throw 'the browser helper did not exit' }
            $bytes = $out.ToArray()
            Assert-True ($bytes.Length -gt 4) "the browser helper answered (stderr: $($helper.StandardError.ReadToEnd()))"
            [Text.Encoding]::UTF8.GetString($bytes, 4, [BitConverter]::ToUInt32($bytes, 0)) | ConvertFrom-Json
        }
        $answer = & $ask $alias
        Assert-Equal $answer.state 'unlocked' 'State the browser helper reports'

        $ran = Invoke-Nw $Nw @('browser', 'off', '--no-prompt')
        Assert-Equal $ran.Ended 0 "packaged nw browser off exit code (output: $($ran.Said))"
        foreach ($told in @($stands.told)) {
            $key = $hostKeys[[array]::IndexOf(@('Chrome', 'Chromium', 'Edge', 'Brave', 'Vivaldi', 'Firefox'), $told)]
            Assert-True (-not (Test-Path $key)) "$told registration removed from the real registry"
        }
        Assert-Equal (& $ask $alias).state 'off' 'State the browser helper reports once turned off'
    } finally {
        & $Nw logout --no-prompt 2>&1 | Out-Null
        & $Nw agent stop --no-prompt 2>&1 | Out-Null
        # Wait for the package's agent to exit, so it cannot register again behind our back.
        $deadline = (Get-Date).AddSeconds(30)
        while ((Get-Process | Where-Object { $_.Path -like "*\WindowsApps\$($Installed.PackageFullName)\*" }) -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 300
        }
        foreach ($key in $hostKeys) {
            try {
                if ($before.ContainsKey($key)) {
                    New-Item $key -Force | Out-Null
                    Set-Item $key -Value $before[$key]
                } elseif (Test-Path $key) {
                    Remove-Item $key -Force
                }
            } catch {
                Write-Host "::warning::Could not put back $($key): $_"
            }
        }
    }
}

# Stand-in browser key for Test-PackagedBrowsers, removed once the package is gone.
$script:StandIn = 'HKCU:\Software\Vivaldi'
$script:MadeStandIn = $false
function Remove-StandIn([switch]$Quietly) {
    if ($script:MadeStandIn -and (Test-Path $script:StandIn)) {
        Remove-Item $script:StandIn -Recurse -Force -ErrorAction $(if ($Quietly) { 'SilentlyContinue' } else { 'Stop' })
    }
    $script:MadeStandIn = $false
}

function Test-Package {
    Test-PackageManifest
    $package = Join-Path $Dist "$name.msix"
    Assert-True (Test-Path $package) "MSIX package exists at $package"
    if (Get-AppxPackage -Name 'NativeWarden.Development') {
        throw 'NativeWarden.Development is already installed. Remove it first: Get-AppxPackage NativeWarden.Development | Remove-AppxPackage'
    }
    $certificate = $null
    $trusted = $null
    $signed = $SignedPackage
    try {
        if (-not $signed) {
            Step 'signing a temporary copy of the MSIX package'
            $sdk = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
            $own = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
            $signtool = Get-ChildItem $sdk -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like "*\$own\signtool.exe" } | Sort-Object FullName | Select-Object -Last 1
            Assert-True $signtool 'Windows SDK signtool.exe found'
            # Subject must match the manifest Publisher; restrict usage to code signing.
            $certificate = New-SelfSignedCertificate -Type Custom -Subject 'CN=NativeWarden Development' `
                -KeyUsage DigitalSignature -FriendlyName 'NativeWarden test package' -CertStoreLocation 'Cert:\CurrentUser\My' `
                -NotAfter (Get-Date).AddDays(2) -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}')
            $public = Join-Path ([IO.Path]::GetTempPath()) "nw-test-$($certificate.Thumbprint).cer"
            Export-Certificate -Cert $certificate -FilePath $public | Out-Null
            $trusted = Import-Certificate -FilePath $public -CertStoreLocation 'Cert:\LocalMachine\TrustedPeople'
            Remove-Item -LiteralPath $public -Force
            $signed = Join-Path ([IO.Path]::GetTempPath()) "nw-test-$($certificate.Thumbprint).msix"
            Copy-Item -LiteralPath $package -Destination $signed -Force
            & $signtool.FullName sign /fd SHA256 /sha1 $certificate.Thumbprint $signed | ForEach-Object { Write-Host "    $_" }
            if ($LASTEXITCODE -ne 0) { throw 'signtool failed to sign the MSIX package.' }
        }

        Step 'installing MSIX package'
        # Ensure Windows App Runtime and VCLibs framework dependencies are present.
        Install-NwRuntime -Platform $Platform
        $runtime = @()
        if (-not (Get-AppxPackage -Name 'Microsoft.VCLibs.140.00.UWPDesktop' | Where-Object { $_.Architecture.ToString() -eq $Platform })) {
            $runtime = @(Get-ChildItem (Join-Path ${env:ProgramFiles(x86)} 'Microsoft SDKs\Windows Kits\10\ExtensionSDKs\Microsoft.VCLibs.Desktop\14.0\Appx\Retail') -Recurse -Filter '*.appx' -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like "*\$arch\*" } | ForEach-Object { $_.FullName })
            Assert-True ($runtime.Count -gt 0) 'VCLibs desktop Appx dependency found in Windows SDK'
        }
        if ($runtime) { Add-AppxPackage -Path $signed -DependencyPath $runtime } else { Add-AppxPackage -Path $signed }
        $installed = Get-AppxPackage -Name 'NativeWarden.Development'
        Assert-True $installed 'package is installed'
        Assert-Equal $installed.Version $version.Package 'Installed package version'
        Assert-Equal $installed.Architecture.ToString().ToLowerInvariant() $arch 'Installed package architecture'
        $asksFor = @($installed.Dependencies | ForEach-Object { $_.Name } | Sort-Object -Unique)
        Assert-Equal ($asksFor -join ', ') "Microsoft.VCLibs.140.00.UWPDesktop, $((Get-NwRuntime).Package)" 'Package framework dependencies'
        $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\NativeWarden.exe'
        Assert-True (Test-Path $alias) 'NativeWarden.exe app execution alias exists'
        $nw = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\nw.exe'
        Assert-True (Test-Path $nw) 'nw.exe app execution alias exists'
        $ran = Invoke-Nw $nw @('--version')
        Assert-Equal $ran.Said "nw $($version.Text)" 'Packaged nw.exe --version'

        Step 'running offline UI tests against packaged app'
        New-Item -ItemType Directory -Force $Profiles | Out-Null
        Test-App $alias $Profiles

        # Test MSIX StartupTask behavior when test server credentials are available.
        if ($env:NW_TEST_SERVER -and $env:NW_TEST_PLAIN_EMAIL -and $env:NW_TEST_PLAIN_PASSWORD) {
            Step 'testing packaged StartupTask integration'
            $before = $env:NW_TEST_APP, $env:NW_TEST_PROFILES, $env:NW_TEST_PACKAGE_FAMILY, $env:NW_RENDER_DIR
            try {
                $env:NW_TEST_APP = $alias
                $env:NW_TEST_PROFILES = $Profiles
                $env:NW_TEST_PACKAGE_FAMILY = $installed.PackageFamilyName
                $env:NW_RENDER_DIR = $null
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'StartupPackaged.ps1') -Platform $Platform |
                    ForEach-Object { Write-Host "    $_" }
                if ($LASTEXITCODE -ne 0) { throw 'StartupPackaged.ps1 failed.' }
            } finally {
                $env:NW_TEST_APP, $env:NW_TEST_PROFILES, $env:NW_TEST_PACKAGE_FAMILY, $env:NW_RENDER_DIR = $before
            }
        } else {
            Write-Host '  (skipping StartupPackaged.ps1: test server credentials not set)'
        }

        Step 'verifying default packaged data directory'
        # Packaged app and CLI must store data in LocalState, not the virtualized LocalCache path.
        $own = Join-Path $env:LOCALAPPDATA "Packages\$($installed.PackageFamilyName)\LocalState"
        $elsewhere = Join-Path $env:LOCALAPPDATA "Packages\$($installed.PackageFamilyName)\LocalCache\Local\nativewarden"
        $env:NW_DATA_DIR = $null
        $running = Start-Process -FilePath $alias -PassThru
        try {
            Wait-Until 'packaged app window' { $running.Refresh(); $running.MainWindowHandle -ne 0 } 60
            Assert-True ($running.Path -like "*\WindowsApps\$($installed.PackageFullName)\NativeWarden.exe") "app runs from WindowsApps package directory: $($running.Path)"
            Start-Sleep -Seconds 3
            $kept = @(Get-ChildItem $own -Recurse -File -ErrorAction SilentlyContinue)
            Assert-True ($kept.Count -gt 0) "app writes profile files to $own"
            Write-Host "    files: $(($kept | ForEach-Object { $_.Name }) -join ', ')"
            Assert-True (-not (Test-Path $elsewhere)) 'nothing written to virtualized LocalCache path'
        } finally {
            Start-Process -FilePath $alias -ArgumentList '--quit' -Wait
            if (-not $running.WaitForExit(20000)) { Stop-Process -Id $running.Id -Force }
        }
        # Verify packaged nw.exe uses the same LocalState directory.
        try {
            $ran = Invoke-Nw $nw @('status', '--no-prompt')
            Assert-Equal $ran.Ended 0 "packaged nw status exit code (output: $($ran.Said))"
            Assert-True ($ran.Said -like '*not logged in*') "packaged nw status reports logged out: $($ran.Said)"
            Assert-True (Test-Path (Join-Path $own 'agent.log')) 'CLI agent writes agent.log to package LocalState'
            Assert-True (-not (Test-Path $elsewhere)) 'CLI writes nothing to virtualized LocalCache path'
        } finally {
            Invoke-Nw $nw @('agent', 'stop', '--no-prompt') | Out-Null
        }

        if ($env:NW_TEST_SERVER -and $env:NW_TEST_PLAIN_EMAIL -and $env:NW_TEST_PLAIN_PASSWORD) {
            Test-PackagedBrowsers $installed $nw
        } else {
            Write-Host '  (skipping browser registration from the package: test server credentials not set)'
        }

        Step 'removing MSIX package and verifying cleanup'
        $family = $installed.PackageFamilyName
        Remove-AppxPackage -Package $installed.PackageFullName
        Assert-True (-not (Get-AppxPackage -Name 'NativeWarden.Development')) 'package is removed'
        Remove-StandIn
        Wait-Until 'package LocalState removed' { -not (Test-Path (Join-Path $env:LOCALAPPDATA "Packages\$family\LocalState")) } 30
    } finally {
        Get-AppxPackage -Name 'NativeWarden.Development' | Remove-AppxPackage -ErrorAction SilentlyContinue
        Remove-StandIn -Quietly
        if ($trusted) { Remove-Item -LiteralPath "Cert:\LocalMachine\TrustedPeople\$($trusted.Thumbprint)" -Force -ErrorAction SilentlyContinue }
        if ($certificate) {
            Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($certificate.Thumbprint)" -Force -ErrorAction SilentlyContinue
            if (-not $SignedPackage -and $signed) { Remove-Item -LiteralPath $signed -Force -ErrorAction SilentlyContinue }
        }
    }
}

$failure = $null
$script:Step = 'starting'
try {
    if ($Try -contains 'Cli') { Test-Cli }
    if ($Try -contains 'Installer') { Test-Installer }
    if ($Try -contains 'Package') { Test-Package }
} catch {
    $failure = "During $($script:Step): $($_.Exception.Message)"
}
if ($failure) {
    Write-Host "::error::$failure"
    exit 1
}
Write-Host "Packaging tests passed ($(($Try | ForEach-Object { $_.ToLowerInvariant() }) -join ', '))."
