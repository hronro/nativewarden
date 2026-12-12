# Tests "Start at sign-in" for MSIX packaged builds via the manifest StartupTask API.
# Invoked by Packaging.ps1 while the test MSIX package is installed (the StartupTask state
# is removed automatically when the package is uninstalled).
#
# Requires NW_TEST_SERVER, NW_TEST_PLAIN_EMAIL, NW_TEST_PLAIN_PASSWORD,
# NW_TEST_PACKAGE_FAMILY, and NW_TEST_APP.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform
)
. (Join-Path $PSScriptRoot 'Ui.ps1')

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_PLAIN_EMAIL', 'NW_TEST_PLAIN_PASSWORD', 'NW_TEST_PACKAGE_FAMILY', 'NW_TEST_APP') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        Write-Host "::error::$name is not set. See the top of this script."
        exit 1
    }
}
$server = $env:NW_TEST_SERVER
$isPlain = $server -like 'http://*' -and $server -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)'

# Registry key backing the MSIX StartupTask state.
$task = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$($env:NW_TEST_PACKAGE_FAMILY)\NativeWardenAtSignIn"
$off = 0
$offByItsUser = 1
$on = 2
function Get-Stands {
    $kept = Get-ItemProperty -Path $task -ErrorAction SilentlyContinue
    if ($null -eq $kept -or $null -eq $kept.State) { return $off }
    [int]$kept.State
}
# Simulates toggling the StartupTask in Windows Settings > Apps > Startup.
function Set-SaidInWindows([bool]$IsOn) {
    if (-not (Test-Path $task)) { New-Item -Path $task -Force | Out-Null }
    Set-ItemProperty -Path $task -Name State -Value $(if ($IsOn) { $on } else { $offByItsUser }) -Type DWord
}
function Show-Settings {
    Open-Settings 'General'
    Wait-Until 'General settings' { Find 'SettingStartup' } 10
    Show-Control 'SettingStartup'
}
function Test-There([string]$Id) { [bool](Find $Id) }

Invoke-Test $Platform 'Release' {
    Step 'logging in'
    Wait-Until 'login form' { Find 'Submit' }
    Set-Typed 'Server' $server
    Set-Typed 'Email' $env:NW_TEST_PLAIN_EMAIL
    Set-Typed 'Password' $env:NW_TEST_PLAIN_PASSWORD
    if ($isPlain) {
        Wait-Until 'plain HTTP warning' { Test-Shown 'AllowUnencrypted' } 10
        Invoke-Pressed 'AllowUnencrypted'
    }
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60

    Step 'checking initial packaged Startup setting (off)'
    Show-Settings
    Assert-True (Test-Enabled 'SettingStartup') 'Startup toggle is enabled'
    Assert-True (-not (Test-Ticked 'SettingStartup')) 'Startup toggle starts off'
    Assert-Equal (Get-Stands) $off 'Initial StartupTask state'
    Assert-True (-not (Test-There 'SettingStartupOpen')) 'Windows Settings link is hidden'

    Step 'enabling packaged StartupTask'
    Invoke-Pressed 'SettingStartup'
    Wait-Until 'Startup toggle on' { Test-Ticked 'SettingStartup' } 10
    Assert-Equal (Get-Stands) $on 'StartupTask state after enabling'
    Assert-True (-not (Test-There 'SettingStartupProblem')) 'no error banner shown'
    Assert-True ((Get-Said 'SettingStartupNote') -like '*minimized to the system tray*') "startup note explains quiet launch: $(Get-Said 'SettingStartupNote')"

    Step 'detecting StartupTask disabled in Windows Settings'
    Set-SaidInWindows $false
    Send-CameBack
    Wait-Until 'Windows Settings link visible' { Test-There 'SettingStartupOpen' } 10
    Assert-True ((Get-Said 'SettingStartupNote') -like '*Startup is disabled in Windows*') "startup note reports disabled in Windows: $(Get-Said 'SettingStartupNote')"
    Assert-True (Test-Ticked 'SettingStartup') 'toggle stays on while user requested startup'
    Assert-Equal (Get-Stands) $offByItsUser 'StartupTask state stays DisabledByUser'

    Step 'disabling in app clears Windows Settings note'
    Invoke-Pressed 'SettingStartup'
    Wait-Until 'Startup toggle off' { -not (Test-Ticked 'SettingStartup') } 10
    Assert-True (-not (Test-There 'SettingStartupOpen')) 'Windows Settings link hidden once disabled in app'
    Assert-Equal (Get-Stands) $offByItsUser 'StartupTask state remains DisabledByUser'

    Step 're-enabling while DisabledByUser shows Windows Settings link again'
    Invoke-Pressed 'SettingStartup'
    Wait-Until 'Startup toggle on and Windows Settings link visible' { (Test-Ticked 'SettingStartup') -and (Test-There 'SettingStartupOpen') } 10
    Assert-Equal (Get-Stands) $offByItsUser 'StartupTask remains DisabledByUser'

    Step 're-enabling in Windows Settings restores normal state'
    Set-SaidInWindows $true
    Send-CameBack
    Wait-Until 'Windows Settings link hidden' { -not (Test-There 'SettingStartupOpen') } 10
    Assert-True (Test-Ticked 'SettingStartup') 'Startup toggle is on'
    Assert-True ((Get-Said 'SettingStartupNote') -like '*system tray*') 'startup note returns to quiet-launch description'

    Step 'disabling packaged StartupTask'
    Invoke-Pressed 'SettingStartup'
    Wait-Until 'Startup toggle off' { -not (Test-Ticked 'SettingStartup') } 10
    Assert-Equal (Get-Stands) $off 'StartupTask state after disabling'
} $null
Write-Host 'Packaged startup tests passed.'
