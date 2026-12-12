# Tests "Start at sign-in" for unpackaged builds: toggling in Settings, registry Run value
# writes, and detecting when disabled in Windows Settings (StartupApproved\Run).
#
# Runs against a stand-in build so registry writes are redirected under NW_TEST_STARTUP
# instead of touching the real user Run key (see Startup.cpp):
#
#   msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=ARM64 -p:NwStandIns=true
#
# Silent tray launch (`--at-sign-in`) is covered in Offline.ps1.
# Requires NW_TEST_SERVER, NW_TEST_PLAIN_EMAIL, and NW_TEST_PLAIN_PASSWORD (set by ..\live-tests.ps1).
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
. (Join-Path $PSScriptRoot 'Ui.ps1')

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_PLAIN_EMAIL', 'NW_TEST_PLAIN_PASSWORD') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        Write-Host "::error::$name is not set. See the top of this script."
        exit 1
    }
}
$server = $env:NW_TEST_SERVER
$password = $env:NW_TEST_PLAIN_PASSWORD
$isPlain = $server -like 'http://*' -and $server -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)'

# Temporary registry root standing in for HKCU\...\Run and StartupApproved\Run.
$under = 'Software\NativeWarden.Tests\' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$env:NW_TEST_STARTUP = $under
$run = "HKCU:\$under\Run"
$approved = "HKCU:\$under\StartupApproved\Run"
$entry = 'NativeWarden'
# Snapshot the real Run value to verify it remains untouched.
$real = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
function Get-Really { (Get-Item $real).GetValue($entry) }
$reallyBefore = Get-Really

# Returns the registered startup command under the test Run key, or null.
function Get-Entered {
    if (-not (Test-Path $run)) { return $null }
    (Get-Item $run).GetValue($entry)
}
# Simulates toggling the entry in Windows Startup Settings (odd first byte = disabled).
function Set-SaidInWindows([bool]$IsOn) {
    if (-not (Test-Path $approved)) { New-Item -Path $approved -Force | Out-Null }
    $bytes = New-Object byte[] 12
    if (-not $IsOn) {
        $bytes[0] = 1
        [BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTimeUtc()).CopyTo($bytes, 4)
    }
    Set-ItemProperty -Path $approved -Name $entry -Value $bytes -Type Binary
}
# Opens General settings and scrolls the Startup toggle into view.
function Show-Settings {
    Open-Settings 'General'
    Wait-Until 'General settings' { Find 'SettingStartup' } 10
    Show-Control 'SettingStartup'
}
function Test-There([string]$Id) { [bool](Find $Id) }

try {
    Invoke-Test $Platform "$Configuration-standins" {
        Step 'logging in'
        Wait-Until 'login form' { Find 'Submit' }
        Set-Typed 'Server' $server
        Set-Typed 'Email' $env:NW_TEST_PLAIN_EMAIL
        Set-Typed 'Password' $password
        if ($isPlain) {
            Wait-Until 'plain HTTP warning' { Test-Shown 'AllowUnencrypted' } 10
            Invoke-Pressed 'AllowUnencrypted'
        }
        Invoke-Pressed 'Submit'
        Wait-Until 'unlocked vault' { Find 'Items' } 60

        Step 'checking initial Startup setting (off)'
        Show-Settings
        $command = '"' + (Resolve-Path $script:AppPath).Path + '" --at-sign-in'
        Assert-True (Test-Enabled 'SettingStartup') 'Startup toggle is enabled'
        Assert-True (-not (Test-Ticked 'SettingStartup')) 'Startup toggle starts off'
        Assert-True ($null -eq (Get-Entered)) 'no Run entry registered yet'
        # With tray icon enabled by default, startup note explains silent launch behavior.
        Assert-True ((Get-Said 'SettingStartupNote') -like '*minimized to the system tray*') "startup note explains quiet launch: $(Get-Said 'SettingStartupNote')"
        Assert-True (-not (Test-There 'SettingStartupOpen')) 'Windows Settings link is hidden'

        Step 'enabling start at sign-in'
        Invoke-Pressed 'SettingStartup'
        Wait-Until 'Startup toggle on' { Test-Ticked 'SettingStartup' } 10
        Assert-True ((Get-Entered) -ieq $command) "Run entry matches executable and --at-sign-in: $(Get-Entered)"
        Assert-True (-not (Test-There 'SettingStartupProblem')) 'no error banner shown'
        Show-Control 'SettingStartup'
        Save-Picture 'settings-startup'

        Step 'detecting startup disabled in Windows Settings'
        Set-SaidInWindows $false
        Send-CameBack
        Wait-Until 'Windows Settings link visible' { Test-There 'SettingStartupOpen' } 10
        Assert-True ((Get-Said 'SettingStartupNote') -like '*Startup is disabled in Windows*') "startup note reports disabled in Windows: $(Get-Said 'SettingStartupNote')"
        Assert-True (Test-Ticked 'SettingStartup') 'toggle stays on while registered'
        Assert-True ((Get-Entered) -ieq $command) 'Run entry remains unchanged'
        Show-Control 'SettingStartup'
        Save-Picture 'settings-startup-off-in-windows'
        Set-SaidInWindows $true
        Send-CameBack
        Wait-Until 'Windows Settings link hidden again' { -not (Test-There 'SettingStartupOpen') } 10
        Assert-True ((Get-Said 'SettingStartupNote') -like '*system tray*') 'startup note returns to quiet-launch description'

        Step 'disabling tray icon hides quiet-launch note'
        # NW_SETTING_STATUS_ICON
        $icon = 'Setting12'
        Assert-True (Test-Ticked $icon) 'tray icon toggle starts on'
        Invoke-Pressed $icon
        Wait-Until 'tray icon toggle off' { -not (Test-Ticked $icon) } 10
        Wait-Until 'quiet-launch note hidden' { -not (Test-There 'SettingStartupNote') } 10
        Assert-True (Test-Ticked 'SettingStartup') 'Startup toggle remains on'
        Invoke-Pressed $icon
        Wait-Until 'tray icon toggle on' { Test-Ticked $icon } 10
        Wait-Until 'quiet-launch note shown again' { (Get-Said 'SettingStartupNote') -like '*system tray*' } 10

        Step 'treating a Run entry for a different path as off'
        Set-ItemProperty -Path $run -Name $entry -Value '"C:\Somewhere else\NativeWarden.exe" --at-sign-in'
        Send-CameBack
        Wait-Until 'Startup toggle off for stale path' { -not (Test-Ticked 'SettingStartup') } 10
        Invoke-Pressed 'SettingStartup'
        Wait-Until 'Startup toggle on' { Test-Ticked 'SettingStartup' } 10
        Assert-True ((Get-Entered) -ieq $command) "re-enabling updates Run entry to current path: $(Get-Entered)"

        Step 'disabling start at sign-in'
        Invoke-Pressed 'SettingStartup'
        Wait-Until 'Startup toggle off' { -not (Test-Ticked 'SettingStartup') } 10
        Assert-True ($null -eq (Get-Entered)) 'Run entry removed'

        Step 'verifying real Windows Run key was untouched'
        Assert-True ((Get-Really) -eq $reallyBefore) 'real HKCU Run entry unchanged'
    } $null
} finally {
    Remove-Item -LiteralPath "HKCU:\$under" -Recurse -Force -ErrorAction SilentlyContinue
    $parent = 'HKCU:\Software\NativeWarden.Tests'
    if ((Test-Path $parent) -and -not (Get-ChildItem $parent)) { Remove-Item -LiteralPath $parent -Force -ErrorAction SilentlyContinue }
}
Write-Host 'Startup tests passed.'
