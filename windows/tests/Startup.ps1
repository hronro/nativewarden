# The tests of starting with Windows, as the settings have it: turning it on and off, what
# the app asks of Windows for it, and what the app says where its user has turned it off in
# Windows' own settings.
#
# An app that is not installed as a package is started at sign-in by an entry among the
# programs Windows runs for the user, in the registry. A test that made that entry would
# have the app started on the machine it ran on, the next time someone signed in to it.
# So these run against the build of the app made for the tests,
#
#   msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=ARM64 -p:NwStandIns=true
#
# in which the app keeps the entry, and what Windows' settings say of it, under a key of
# the registry that NW_TEST_STARTUP names, where Windows does not look. See Startup.cpp.
# Everything else is the app as it is. That Windows starts the app from the real entry, at
# a real sign-in, is tried by hand.
#
# That the app then starts without a window, where it keeps an icon to be found by, needs
# no account and is in Offline.ps1.
#
# They take an account without two-step login, as
# `cargo run --package nw-testkit --example seed` makes one and prints it: NW_TEST_SERVER,
# NW_TEST_PLAIN_EMAIL and NW_TEST_PLAIN_PASSWORD. `..\live-tests.ps1` makes the account and
# runs this, where there is such a build.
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

# The key that stands in for the two lists Windows keeps, and the name of the app's entry.
$under = 'Software\NativeWarden.Tests\' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$env:NW_TEST_STARTUP = $under
$run = "HKCU:\$under\Run"
$approved = "HKCU:\$under\StartupApproved\Run"
$entry = 'NativeWarden'
# Where Windows really looks, which these tests are to leave as they found it.
$real = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
function Get-Really { (Get-Item $real).GetValue($entry) }
$reallyBefore = Get-Really

# The command that is entered for the app, or nothing.
function Get-Entered {
    if (-not (Test-Path $run)) { return $null }
    (Get-Item $run).GetValue($entry)
}
# Plays the switch for the app's entry in Windows' settings, which writes a few bytes: the
# first odd for an entry that is turned off, and the time it was turned off after it.
function Set-SaidInWindows([bool]$IsOn) {
    if (-not (Test-Path $approved)) { New-Item -Path $approved -Force | Out-Null }
    $bytes = New-Object byte[] 12
    if (-not $IsOn) {
        $bytes[0] = 1
        [BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTimeUtc()).CopyTo($bytes, 4)
    }
    Set-ItemProperty -Path $approved -Name $entry -Value $bytes -Type Binary
}
# The row is the last of the page, further down than the window shows.
function Show-Settings {
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Find 'SettingStartup' } 10
    Show-Control 'SettingStartup'
}
# Whether something of the row is there at all, in view or not: what the row has nothing
# to say with is not part of the page.
function Test-There([string]$Id) { [bool](Find $Id) }

try {
    Invoke-Test $Platform "$Configuration-standins" {
        Step 'logging in'
        Wait-Until 'the login form' { Find 'Submit' }
        Set-Typed 'Server' $server
        Set-Typed 'Email' $env:NW_TEST_PLAIN_EMAIL
        Set-Typed 'Password' $password
        if ($isPlain) {
            Wait-Until 'the warning about plain HTTP' { Test-Shown 'AllowUnencrypted' } 10
            Invoke-Pressed 'AllowUnencrypted'
        }
        Invoke-Pressed 'Submit'
        Wait-Until 'the open vault' { Find 'Items' } 60

        Step 'finding starting with Windows in the settings, turned off'
        Show-Settings
        $command = '"' + (Resolve-Path $script:AppPath).Path + '" --at-sign-in'
        Assert-True (Test-Enabled 'SettingStartup') 'it can be turned on'
        Assert-True (-not (Test-Ticked 'SettingStartup')) 'it is off until it is turned on'
        Assert-True ($null -eq (Get-Entered)) 'nothing is entered for the app'
        # The app keeps an icon in the notification area unless it is told not to, and an
        # app that Windows starts is then found there.
        Assert-True ((Get-Said 'SettingStartupNote') -like '*notification area*without a window*') "the settings say how it then starts: $(Get-Said 'SettingStartupNote')"
        Assert-True (-not (Test-There 'SettingStartupOpen')) 'nothing leads to Windows'' settings while there is nothing to do there'

        Step 'turning it on, which enters the app among what Windows starts'
        Invoke-Pressed 'SettingStartup'
        Wait-Until 'the switch, turned on' { Test-Ticked 'SettingStartup' } 10
        Assert-True ((Get-Entered) -ieq $command) "the app is entered by where it is, with the word that says who started it: $(Get-Entered)"
        Assert-True (-not (Test-There 'SettingStartupProblem')) 'nothing went wrong'
        Show-Control 'SettingStartup'
        Save-Picture 'settings-startup'

        Step 'its user turning it off in Windows'' settings, which the app shows and does not undo'
        Set-SaidInWindows $false
        Send-CameBack
        Wait-Until 'the way to Windows'' settings' { Test-There 'SettingStartupOpen' } 10
        Assert-True ((Get-Said 'SettingStartupNote') -like '*Windows has this turned off*') "the settings say why nothing starts: $(Get-Said 'SettingStartupNote')"
        Assert-True (Test-Ticked 'SettingStartup') 'the switch still says what the app asked for'
        Assert-True ((Get-Entered) -ieq $command) 'and the entry is as it was'
        Show-Control 'SettingStartup'
        Save-Picture 'settings-startup-off-in-windows'
        Set-SaidInWindows $true
        Send-CameBack
        Wait-Until 'the way to Windows'' settings to go' { -not (Test-There 'SettingStartupOpen') } 10
        Assert-True ((Get-Said 'SettingStartupNote') -like '*notification area*') 'what is said is again how it starts'

        Step 'keeping no icon, with which there is a window when Windows starts the app'
        # The setting by its number in the core's list: NW_SETTING_STATUS_ICON.
        $icon = 'Setting12'
        Assert-True (Test-Ticked $icon) 'the app keeps its icon until it is told not to'
        Invoke-Pressed $icon
        Wait-Until 'the icon turned off' { -not (Test-Ticked $icon) } 10
        Wait-Until 'nothing said of starting without a window' { -not (Test-There 'SettingStartupNote') } 10
        Assert-True (Test-Ticked 'SettingStartup') 'starting with Windows is on as before'
        Invoke-Pressed $icon
        Wait-Until 'the icon turned on' { Test-Ticked $icon } 10
        Wait-Until 'word of starting without a window again' { (Get-Said 'SettingStartupNote') -like '*notification area*' } 10

        Step 'an entry for a copy of the app somewhere else, which starts nothing that is this'
        Set-ItemProperty -Path $run -Name $entry -Value '"C:\Somewhere else\NativeWarden.exe" --at-sign-in'
        Send-CameBack
        Wait-Until 'the switch, turned off' { -not (Test-Ticked 'SettingStartup') } 10
        Invoke-Pressed 'SettingStartup'
        Wait-Until 'the switch, turned on' { Test-Ticked 'SettingStartup' } 10
        Assert-True ((Get-Entered) -ieq $command) "turning it on enters this copy: $(Get-Entered)"

        Step 'turning it off, which takes the entry away'
        Invoke-Pressed 'SettingStartup'
        Wait-Until 'the switch, turned off' { -not (Test-Ticked 'SettingStartup') } 10
        Assert-True ($null -eq (Get-Entered)) 'nothing is entered for the app any more'

        Step 'looking at what Windows really starts, which is as it was'
        Assert-True ((Get-Really) -eq $reallyBefore) 'the tests entered nothing where Windows looks'
    } $null
} finally {
    Remove-Item -LiteralPath "HKCU:\$under" -Recurse -Force -ErrorAction SilentlyContinue
    $parent = 'HKCU:\Software\NativeWarden.Tests'
    if ((Test-Path $parent) -and -not (Get-ChildItem $parent)) { Remove-Item -LiteralPath $parent -Force -ErrorAction SilentlyContinue }
}
Write-Host 'Starting with Windows is turned on and off in the settings, enters the app where Windows looks for what to start, and says where Windows has it turned off.'
