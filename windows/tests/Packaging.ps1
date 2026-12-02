# The tests of the app as it is handed out: that the installer sets it up and takes it away
# again, that the package installs, and that the app each of them leaves is the app, by the
# same tests that try it where it was built. And of `nw` by itself, as it is handed out to
# whoever wants the command line and not the app.
#
#   .\Packaging.ps1 -Platform x64 -Dist ..\dist                  # all of them
#   .\Packaging.ps1 -Platform x64 -Dist ..\dist -Try Installer   # one of them
#
# It installs the app for whoever runs it, and removes it again. So it does nothing on a
# machine where the app is installed already: that copy is somebody's. And like the other
# tests that drive the app, it has the screen of the machine while it runs.
#
# A package only installs if it is signed by a certificate the machine trusts. The one the
# build leaves is not signed, since the Store signs what it hands out. So the test makes a
# certificate of its own, has the machine trust it, which takes an administrator, signs a
# copy of the package, and takes the certificate away again. -SignedPackage names a package
# that is signed and trusted already, and nothing is made or trusted here.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [Parameter(Mandatory = $true)][string]$Dist,
    [ValidateSet('Installer', 'Package', 'Cli')][string[]]$Try = @('Installer', 'Package', 'Cli'),
    [string]$SignedPackage,
    # Where the app's profiles are kept while a package is tried: not under the user's
    # folder for programs' data, where Windows keeps what a package writes apart.
    [string]$Profiles = $(if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { Join-Path $env:SystemDrive 'nw-test-profiles' })
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\version.ps1')

$version = Get-NwVersion
$arch = $Platform.ToLowerInvariant()
$name = "NativeWarden-$($version.Text)-windows-$arch"
$Dist = (Resolve-Path $Dist).Path

function Assert-True($Condition, [string]$Message) {
    if (-not $Condition) { throw "Expected that $Message." }
}
function Assert-Equal($Actual, $Expected, [string]$What) {
    if ($Actual -ne $Expected) { throw "$What is '$Actual', and was expected to be '$Expected'." }
}
function Wait-Until([string]$What, [scriptblock]$Is, [int]$Seconds = 30) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Is)) {
        if ((Get-Date) -gt $deadline) { throw "Waited $Seconds seconds for $What, which never came." }
        Start-Sleep -Milliseconds 300
    }
}
function Step([string]$What) {
    $script:Step = $What
    Write-Host "- $What"
}

# The tests that need no server, against a copy of the app that is named: the ones that
# start it, look at its login form, start it twice, and start it as Windows does.
function Test-App([string]$App, [string]$ProfilesIn) {
    $before = $env:NW_TEST_APP, $env:NW_TEST_PROFILES, $env:NW_RENDER_DIR
    try {
        $env:NW_TEST_APP = $App
        $env:NW_TEST_PROFILES = $ProfilesIn
        # The pictures are the same as the ones of the app where it was built.
        $env:NW_RENDER_DIR = $null
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'Offline.ps1') -Platform $Platform |
            ForEach-Object { Write-Host "    $_" }
        if ($LASTEXITCODE -ne 0) { throw "The app's own tests failed against $App." }
    } finally {
        $env:NW_TEST_APP, $env:NW_TEST_PROFILES, $env:NW_RENDER_DIR = $before
    }
}

# The folders its user's command lines look in for a program, as Windows keeps them.
function Get-UserPath {
    $kept = (Get-Item 'HKCU:\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    @($kept.Split(';') | Where-Object { $_ })
}

# What `nw` says when it is run, and how it ended: a command line is tried by running it.
function Invoke-Nw([string]$Program, [string[]]$Arguments) {
    $said = & $Program @Arguments 2>&1 | ForEach-Object { "$_" }
    [pscustomobject]@{ Said = ($said -join "`n"); Ended = $LASTEXITCODE }
}

# MARK: The command line by itself

function Test-Cli {
    $zip = Join-Path $Dist "nw-$($version.Text)-windows-$arch.zip"
    Assert-True (Test-Path $zip) "there is a zip of the command line at $zip"
    $unpacked = Join-Path ([IO.Path]::GetTempPath()) "nw-test-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    $profile = "$unpacked-profile"
    try {
        Step 'unpacking the command line, which is one program'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $unpacked)
        Assert-Equal ((Get-ChildItem $unpacked -Recurse -File | ForEach-Object { $_.Name } | Sort-Object) -join ', ') 'LICENSE.txt, nw.exe' 'What the zip has in it'
        $nw = Join-Path $unpacked 'nw.exe'
        $ran = Invoke-Nw $nw @('--version')
        Assert-Equal $ran.Said "nw $($version.Text)" 'What the command line says it is'

        Step 'running it where it was put, with nothing beside it'
        # On a profile of its own, with nobody logged in: it starts its agent, asks it, and
        # says so. Then the agent is told to end.
        New-Item -ItemType Directory -Force $profile | Out-Null
        $env:NW_DATA_DIR = $profile
        try {
            $ran = Invoke-Nw $nw @('status', '--no-prompt')
            Assert-Equal $ran.Ended 0 "The exit code of nw status, which said: $($ran.Said)"
            Assert-True ($ran.Said -like '*not logged in*') "it says that nobody is logged in: $($ran.Said)"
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

# MARK: The installer

function Test-Installer {
    $setup = Join-Path $Dist "$name-setup.exe"
    Assert-True (Test-Path $setup) "there is an installer at $setup"
    $folder = Join-Path $env:LOCALAPPDATA 'Programs\NativeWarden'
    $exe = Join-Path $folder 'NativeWarden.exe'
    $shortcut = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\NativeWarden.lnk'
    $listed = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{6F0B8A51-6B2B-4E0E-9C55-3D0B6E4E7F21}_is1'
    $run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $approved = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
    if ((Test-Path $folder) -or (Test-Path $listed)) {
        throw "The app is installed on this machine already, at $folder. This test installs it and takes it away again, and will not do that to a copy that is somebody's."
    }
    # An entry for another copy of the app, as a machine it is built on may have: it is
    # put back as it was whatever happens here, and is no business of this installer's.
    $entered = (Get-ItemProperty $run -ErrorAction SilentlyContinue).NativeWarden
    # Where command lines look for programs, which is to be as it was once the app is gone.
    $pathBefore = (Get-UserPath) -join ';'
    $bin = Join-Path $folder 'bin'
    $log = Join-Path ([IO.Path]::GetTempPath()) "nw-setup-$([Guid]::NewGuid().ToString('N').Substring(0, 8)).log"
    try {
        Step 'setting the app up, with nothing asked'
        $ran = Start-Process -FilePath $setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$log`"" -Wait -PassThru
        Assert-Equal $ran.ExitCode 0 'The exit code of the installer'
        Assert-True (Test-Path $exe) "the app is in the user's own folder for programs, at $exe"
        Assert-True (Test-Path (Join-Path $folder 'LICENSE.txt')) 'the licence it is handed out under is with it'
        Assert-Equal (Get-Item $exe).VersionInfo.ProductVersion $version.Text 'The version of the app that was set up'
        Assert-True (Test-Path $shortcut) 'it is on the Start menu'
        $points = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut).TargetPath
        Assert-Equal $points $exe 'What the Start menu starts'
        $says = Get-ItemProperty $listed
        Assert-Equal $says.DisplayName 'NativeWarden' 'What Windows lists it as, among the installed apps'
        Assert-Equal $says.DisplayVersion $version.Text 'The version Windows lists it with'
        Assert-True (-not (Get-ChildItem $folder -Recurse -Include *.pdb, *.lib, *.exp)) 'nothing is set up that only whoever builds the app has a use for'
        # The command line comes with the app, and command lines are told where it is.
        $ran = Invoke-Nw (Join-Path $bin 'nw.exe') @('--version')
        Assert-Equal $ran.Said "nw $($version.Text)" 'What the command line that was set up says it is'
        Assert-True ((Get-UserPath) -contains $bin) "command lines look for programs in $bin"
        Assert-Equal (@(Get-UserPath | Where-Object { $_ -eq $bin }).Count) 1 'How often that folder is among them'

        Step 'the app that was set up, by its own tests'
        Test-App $exe $null

        Step 'setting it up again over a copy that is running, which is told to end first'
        $profile = Join-Path ([IO.Path]::GetTempPath()) "nw-test-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
        New-Item -ItemType Directory -Force $profile | Out-Null
        [IO.File]::WriteAllText((Join-Path $profile 'settings.json'), '{"status_icon": true}')
        $env:NW_DATA_DIR = $profile
        try {
            $running = Start-Process -FilePath $exe -PassThru
            Wait-Until 'the app''s window' { $running.Refresh(); $running.MainWindowHandle -ne 0 } 60
            $ran = Start-Process -FilePath $setup -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru
            Assert-Equal $ran.ExitCode 0 'The exit code of the installer, over a running copy'
            Assert-True ($running.WaitForExit(20000)) 'the copy that was running has ended'
            Assert-Equal (@(Get-UserPath | Where-Object { $_ -eq $bin }).Count) 1 'How often the command line''s folder is among those that are looked in, after a second time'
        } finally {
            if ($running -and -not $running.HasExited) { Stop-Process -Id $running.Id -Force }
            $env:NW_DATA_DIR = $null
            Remove-Item -LiteralPath $profile -Recurse -Force -ErrorAction SilentlyContinue
        }

        Step 'taking it away again, with what it had Windows start'
        # As the app enters itself when it is asked to start with Windows, and as Windows
        # writes what its user said of the entry. Where another copy is entered, that entry
        # is left alone, here and by the uninstaller.
        if (-not $entered) {
            Set-ItemProperty $run -Name NativeWarden -Value "`"$exe`" --at-sign-in"
            New-Item $approved -Force | Out-Null
            Set-ItemProperty $approved -Name NativeWarden -Value ([byte[]](2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) -Type Binary
        }
        $remover = Join-Path $folder 'unins000.exe'
        Assert-True (Test-Path $remover) 'the app comes with what takes it away'
        Start-Process -FilePath $remover -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait
        Wait-Until 'the app''s folder to be gone' { -not (Test-Path $folder) } 60
        Assert-True (-not (Test-Path $shortcut)) 'it is off the Start menu'
        Assert-True (-not (Test-Path $listed)) 'Windows no longer lists it'
        Assert-Equal ((Get-UserPath) -join ';') $pathBefore 'Where command lines look for programs, which is as it was before the app was set up'
        if (-not $entered) {
            Assert-True (-not (Get-ItemProperty $run -ErrorAction SilentlyContinue).NativeWarden) 'Windows is no longer told to start it'
            Assert-True (-not (Get-ItemProperty $approved -ErrorAction SilentlyContinue).NativeWarden) 'nor keeps what was said of that'
        } else {
            Assert-Equal (Get-ItemProperty $run).NativeWarden $entered 'The entry of another copy of the app, which is not this installer''s'
        }
    } finally {
        # Whatever went wrong, the machine is left without what this put on it.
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

# MARK: The package

function Test-Package {
    $package = Join-Path $Dist "$name.msix"
    Assert-True (Test-Path $package) "there is a package at $package"
    if (Get-AppxPackage -Name 'NativeWarden.Development') {
        throw 'The package that is made for trying is installed on this machine already. Remove it first: Get-AppxPackage NativeWarden.Development | Remove-AppxPackage'
    }
    $certificate = $null
    $trusted = $null
    $signed = $SignedPackage
    try {
        if (-not $signed) {
            Step 'signing a copy of the package with a certificate made for the purpose'
            $sdk = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
            $own = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
            $signtool = Get-ChildItem $sdk -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like "*\$own\signtool.exe" } | Sort-Object FullName | Select-Object -Last 1
            Assert-True $signtool 'the Windows SDK has what signs a package'
            # Its subject is the publisher the package names, as Windows requires, and it is
            # good for signing code and nothing else.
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
            if ($LASTEXITCODE -ne 0) { throw 'The package could not be signed.' }
        }

        Step 'installing the package'
        # The one thing the package asks for beside itself is Visual C++'s runtime, as a
        # package of Microsoft's that the Store installs with it. A machine that does not
        # have it yet is given the one the Windows SDK comes with.
        $runtime = @()
        if (-not (Get-AppxPackage -Name 'Microsoft.VCLibs.140.00.UWPDesktop' | Where-Object { $_.Architecture.ToString() -eq $Platform })) {
            $runtime = @(Get-ChildItem (Join-Path ${env:ProgramFiles(x86)} 'Microsoft SDKs\Windows Kits\10\ExtensionSDKs\Microsoft.VCLibs.Desktop\14.0\Appx\Retail') -Recurse -Filter '*.appx' -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like "*\$arch\*" } | ForEach-Object { $_.FullName })
            Assert-True ($runtime.Count -gt 0) 'the Windows SDK has Visual C++''s runtime as a package, for a machine that lacks it'
        }
        if ($runtime) { Add-AppxPackage -Path $signed -DependencyPath $runtime } else { Add-AppxPackage -Path $signed }
        $installed = Get-AppxPackage -Name 'NativeWarden.Development'
        Assert-True $installed 'Windows has the package'
        Assert-Equal $installed.Version $version.Package 'The version of the package, which is the version''s three numbers and a 0'
        Assert-Equal $installed.Architecture.ToString().ToLowerInvariant() $arch 'What kind of machine the package is for'
        $asksFor = @($installed.Dependencies | ForEach-Object { $_.Name })
        Assert-Equal ($asksFor -join ', ') 'Microsoft.VCLibs.140.00.UWPDesktop' 'What the package asks for beside itself'
        $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\NativeWarden.exe'
        Assert-True (Test-Path $alias) 'the app can be started by its name'
        $nw = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\nw.exe'
        Assert-True (Test-Path $nw) 'and so can the command line that comes with it'
        $ran = Invoke-Nw $nw @('--version')
        Assert-Equal $ran.Said "nw $($version.Text)" 'What the package''s command line says it is'

        Step 'the app that the package is, by its own tests'
        New-Item -ItemType Directory -Force $Profiles | Out-Null
        Test-App $alias $Profiles

        # With an account to log in to, the one thing the app does another way as a
        # package: starting with Windows. See StartupPackaged.ps1.
        if ($env:NW_TEST_SERVER -and $env:NW_TEST_PLAIN_EMAIL -and $env:NW_TEST_PLAIN_PASSWORD) {
            Step 'starting with Windows, as a package asks for it'
            $before = $env:NW_TEST_APP, $env:NW_TEST_PROFILES, $env:NW_TEST_PACKAGE_FAMILY, $env:NW_RENDER_DIR
            try {
                $env:NW_TEST_APP = $alias
                $env:NW_TEST_PROFILES = $Profiles
                $env:NW_TEST_PACKAGE_FAMILY = $installed.PackageFamilyName
                $env:NW_RENDER_DIR = $null
                & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'StartupPackaged.ps1') -Platform $Platform |
                    ForEach-Object { Write-Host "    $_" }
                if ($LASTEXITCODE -ne 0) { throw 'Starting with Windows does not work as it should in the app as a package.' }
            } finally {
                $env:NW_TEST_APP, $env:NW_TEST_PROFILES, $env:NW_TEST_PACKAGE_FAMILY, $env:NW_RENDER_DIR = $before
            }
        } else {
            Write-Host '  (there is no account to log in to, so starting with Windows was not tried in the package: see StartupPackaged.ps1)'
        }

        Step 'where the app keeps its files when nobody says where'
        # In the folder Windows made for the package, and nowhere under the folder of a copy
        # that is no package: the two would otherwise be one account's files in two places.
        $own = Join-Path $env:LOCALAPPDATA "Packages\$($installed.PackageFamilyName)\LocalState"
        $elsewhere = Join-Path $env:LOCALAPPDATA "Packages\$($installed.PackageFamilyName)\LocalCache\Local\nativewarden"
        $env:NW_DATA_DIR = $null
        $running = Start-Process -FilePath $alias -PassThru
        try {
            Wait-Until 'the app''s window' { $running.Refresh(); $running.MainWindowHandle -ne 0 } 60
            Assert-True ($running.Path -like "*\WindowsApps\$($installed.PackageFullName)\NativeWarden.exe") "the app runs from the package: $($running.Path)"
            Start-Sleep -Seconds 3
            $kept = @(Get-ChildItem $own -Recurse -File -ErrorAction SilentlyContinue)
            Assert-True ($kept.Count -gt 0) "the app keeps its files in the package's own folder, $own"
            Write-Host "    in it: $(($kept | ForEach-Object { $_.Name }) -join ', ')"
            Assert-True (-not (Test-Path $elsewhere)) 'and nothing where Windows keeps apart what a package writes elsewhere'
        } finally {
            Start-Process -FilePath $alias -ArgumentList '--quit' -Wait
            if (-not $running.WaitForExit(20000)) { Stop-Process -Id $running.Id -Force }
        }
        # The command line is of one mind with the app: asked something with no app
        # running, it starts its agent, which writes what it has to say into the same
        # folder, and nowhere else.
        try {
            $ran = Invoke-Nw $nw @('status', '--no-prompt')
            Assert-Equal $ran.Ended 0 "The exit code of the package's nw status, which said: $($ran.Said)"
            Assert-True ($ran.Said -like '*not logged in*') "it says that nobody is logged in: $($ran.Said)"
            Assert-True (Test-Path (Join-Path $own 'agent.log')) "the command line's agent keeps its files in the package's own folder too"
            Assert-True (-not (Test-Path $elsewhere)) 'and nothing where Windows keeps apart what a package writes elsewhere'
        } finally {
            Invoke-Nw $nw @('agent', 'stop', '--no-prompt') | Out-Null
        }

        Step 'removing the package, and its files with it'
        $family = $installed.PackageFamilyName
        Remove-AppxPackage -Package $installed.PackageFullName
        Assert-True (-not (Get-AppxPackage -Name 'NativeWarden.Development')) 'Windows no longer has the package'
        Wait-Until 'the package''s folder to be gone' { -not (Test-Path (Join-Path $env:LOCALAPPDATA "Packages\$family\LocalState")) } 30
    } finally {
        Get-AppxPackage -Name 'NativeWarden.Development' | Remove-AppxPackage -ErrorAction SilentlyContinue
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
    $failure = "While $($script:Step): $($_.Exception.Message)"
}
if ($failure) {
    Write-Host "::error::$failure"
    exit 1
}
Write-Host "What is handed out is what was built: $(($Try | ForEach-Object { $_.ToLowerInvariant() }) -join ', ') tried, each where it was set up, and taken away again."
