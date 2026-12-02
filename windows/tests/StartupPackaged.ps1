# The tests of starting with Windows where the app is a package, as the Microsoft Store has
# it: turning it on and off in the settings, what the app asks of Windows for it, and what
# the app says where its user has turned it off in Windows' own settings.
#
# A package enters itself nowhere. It says in its manifest that it can be started, asks
# Windows to, and Windows keeps the answer, beside what else it keeps for the package. That
# is where this looks, and where it plays the switch of Windows' own settings. What it
# turns on is the task of a package that is installed for this test and removed after it,
# and the task goes with the package.
#
# `Packaging.ps1` runs this, between installing the package and removing it, where there is
# an account to log in to: NW_TEST_SERVER, NW_TEST_PLAIN_EMAIL and NW_TEST_PLAIN_PASSWORD, as
# `cargo run --package nw-testkit --example seed` makes one and prints it. It is told the
# package by NW_TEST_PACKAGE_FAMILY, and the app by NW_TEST_APP, the name the package is
# started by.
#
# That Windows then starts the package when its user signs in, with the word that tells the
# app so, is not something a test can see: it takes signing out and in again.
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

# Where Windows keeps what it was asked and what its user said, for the package's task.
$task = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\$($env:NW_TEST_PACKAGE_FAMILY)\NativeWardenAtSignIn"
$off = 0
$offByItsUser = 1
$on = 2
function Get-Stands {
    $kept = Get-ItemProperty -Path $task -ErrorAction SilentlyContinue
    if ($null -eq $kept -or $null -eq $kept.State) { return $off }
    [int]$kept.State
}
# Plays the switch for the app in Windows' settings, under Apps and Startup.
function Set-SaidInWindows([bool]$IsOn) {
    if (-not (Test-Path $task)) { New-Item -Path $task -Force | Out-Null }
    Set-ItemProperty -Path $task -Name State -Value $(if ($IsOn) { $on } else { $offByItsUser }) -Type DWord
}
function Show-Settings {
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Find 'SettingStartup' } 10
    Show-Control 'SettingStartup'
}
function Test-There([string]$Id) { [bool](Find $Id) }

Invoke-Test $Platform 'Release' {
    Step 'logging in'
    Wait-Until 'the login form' { Find 'Submit' }
    Set-Typed 'Server' $server
    Set-Typed 'Email' $env:NW_TEST_PLAIN_EMAIL
    Set-Typed 'Password' $env:NW_TEST_PLAIN_PASSWORD
    if ($isPlain) {
        Wait-Until 'the warning about plain HTTP' { Test-Shown 'AllowUnencrypted' } 10
        Invoke-Pressed 'AllowUnencrypted'
    }
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'Items' } 60

    Step 'finding starting with Windows in the settings, turned off'
    Show-Settings
    Assert-True (Test-Enabled 'SettingStartup') 'it can be turned on'
    Assert-True (-not (Test-Ticked 'SettingStartup')) 'it is off until it is turned on'
    Assert-Equal (Get-Stands) $off 'How the package''s task stands with Windows, before anything is asked'
    Assert-True (-not (Test-There 'SettingStartupOpen')) 'nothing leads to Windows'' settings while there is nothing to do there'

    Step 'turning it on, which asks Windows to start the package'
    Invoke-Pressed 'SettingStartup'
    Wait-Until 'the switch, turned on' { Test-Ticked 'SettingStartup' } 10
    Assert-Equal (Get-Stands) $on 'How the task stands with Windows once the app asked'
    Assert-True (-not (Test-There 'SettingStartupProblem')) 'nothing went wrong'
    Assert-True ((Get-Said 'SettingStartupNote') -like '*notification area*without a window*') "the settings say how it then starts: $(Get-Said 'SettingStartupNote')"

    Step 'its user turning it off in Windows'' settings, which the app shows and does not undo'
    Set-SaidInWindows $false
    Send-CameBack
    Wait-Until 'the way to Windows'' settings' { Test-There 'SettingStartupOpen' } 10
    Assert-True ((Get-Said 'SettingStartupNote') -like '*Windows has this turned off*') "the settings say why nothing starts: $(Get-Said 'SettingStartupNote')"
    Assert-True (Test-Ticked 'SettingStartup') 'the switch still says what the app asked for'
    Assert-Equal (Get-Stands) $offByItsUser 'How the task stands, which is as its user left it'

    Step 'turning it off in the app as well, after which nothing is said of Windows'
    Invoke-Pressed 'SettingStartup'
    Wait-Until 'the switch, turned off' { -not (Test-Ticked 'SettingStartup') } 10
    Assert-True (-not (Test-There 'SettingStartupOpen')) 'an app that asks for nothing has nothing turned off'
    Assert-Equal (Get-Stands) $offByItsUser 'How the task stands, which is still as its user left it'

    Step 'asking again, which Windows does not grant over its user''s no'
    Invoke-Pressed 'SettingStartup'
    Wait-Until 'the switch, turned on, and the way to Windows'' settings' { (Test-Ticked 'SettingStartup') -and (Test-There 'SettingStartupOpen') } 10
    Assert-Equal (Get-Stands) $offByItsUser 'How the task stands: the app did not undo what its user said'

    Step 'its user turning it on again in Windows'' settings'
    Set-SaidInWindows $true
    Send-CameBack
    Wait-Until 'the way to Windows'' settings to go' { -not (Test-There 'SettingStartupOpen') } 10
    Assert-True (Test-Ticked 'SettingStartup') 'the switch is on'
    Assert-True ((Get-Said 'SettingStartupNote') -like '*notification area*') 'what is said is again how it starts'

    Step 'turning it off, which has Windows start the package no longer'
    Invoke-Pressed 'SettingStartup'
    Wait-Until 'the switch, turned off' { -not (Test-Ticked 'SettingStartup') } 10
    Assert-Equal (Get-Stands) $off 'How the task stands once the app asked for it no longer'
} $null
Write-Host 'Starting with Windows is turned on and off in the settings of the app as a package, asks Windows for what the package said it can do, and says where Windows has it turned off.'
