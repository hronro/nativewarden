# The tests of typing a login into another program's window: the setting for it, the
# shortcut, a login that is typed without asking, the window that asks which login where
# there is a choice or a reason to ask, a login that asks for the master password, and a
# vault that is locked when the shortcut is pressed.
#
# The other program is a window these tests make, in a process of its own, with a field for
# a username, one for a password and a button, of the kind that says what each of them is
# to whatever asks, as a screen reader does and as the app does to know where the keyboard
# is. It writes what is in its fields to a file, which is how the tests read what was typed. The shortcut is pressed for real, and what
# the app types is typed for real, into whatever is in front: so, unlike the rest of the
# tests, these take the keyboard and the mouse of the machine they run on while they run.
#
# Which logins are for a window, when the user is asked and what is typed are the core's
# to say, and are tested there without a desktop. What is tested here is that the app does
# what the core says: with the right window, at the right moment, and nowhere else.
#
# They take an account without two-step login, as
# `cargo run --package nw-testkit --example seed` makes one and prints it: NW_TEST_SERVER,
# NW_TEST_PLAIN_EMAIL and NW_TEST_PLAIN_PASSWORD. `..\live-tests.ps1` makes the account and
# runs this.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
. (Join-Path $PSScriptRoot 'Ui.ps1')
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class NwKeys {
  [DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
}
"@

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_PLAIN_EMAIL', 'NW_TEST_PLAIN_PASSWORD') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        Write-Host "::error::$name is not set. See the top of this script."
        exit 1
    }
}
$server = $env:NW_TEST_SERVER
$password = $env:NW_TEST_PLAIN_PASSWORD
$isPlain = $server -like 'http://*' -and $server -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)'
# The setting by its number in the core's list: NW_SETTING_AUTOTYPE.
$setting = 'Setting14'

# The other program: where it writes what is in its fields, and the program itself.
$stamp = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$typedFile = Join-Path ([IO.Path]::GetTempPath()) "nw-typed-$stamp.txt"
$targetFile = Join-Path ([IO.Path]::GetTempPath()) "nw-typing-target-$stamp.ps1"
[IO.File]::WriteAllText($targetFile, @'
param([string]$Title, [string]$Typed)
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
$window = New-Object Windows.Window
$window.Title = $Title
$window.WindowStartupLocation = 'Manual'
$window.Left = 300; $window.Top = 120; $window.Width = 420; $window.Height = 240
$panel = New-Object Windows.Controls.StackPanel
$panel.Margin = '20'
$user = New-Object Windows.Controls.TextBox
$user.Margin = '0,0,0,12'
[Windows.Automation.AutomationProperties]::SetAutomationId($user, 'user')
$pass = New-Object Windows.Controls.PasswordBox
$pass.Margin = '0,0,0,12'
[Windows.Automation.AutomationProperties]::SetAutomationId($pass, 'pass')
$button = New-Object Windows.Controls.Button
$button.Content = 'Nothing'; $button.Width = 120; $button.HorizontalAlignment = 'Left'
[Windows.Automation.AutomationProperties]::SetAutomationId($button, 'button')
$said = { [IO.File]::WriteAllText($Typed, $user.Text + '|' + $pass.Password) }
$user.add_TextChanged($said)
$pass.add_PasswordChanged($said)
[void]$panel.Children.Add($user)
[void]$panel.Children.Add($pass)
[void]$panel.Children.Add($button)
$window.Content = $panel
[void]$window.ShowDialog()
'@)
$script:Target = $null
function Start-Target([string]$Title) {
    Stop-Target
    [IO.File]::WriteAllText($typedFile, '|')
    # One text for all of it, with the marks that keep a title of several words together.
    $with = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$targetFile`" -Title `"$Title`" -Typed `"$typedFile`""
    $script:Target = Start-Process -FilePath 'powershell.exe' -ArgumentList $with -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    while ($script:Target.MainWindowHandle -eq 0) {
        if ($script:Target.HasExited) { throw 'The other program ended as it started.' }
        if ((Get-Date) -gt $deadline) { throw 'The other program showed no window.' }
        Start-Sleep -Milliseconds 200
        $script:Target.Refresh()
    }
}
function Stop-Target {
    if ($script:Target -and -not $script:Target.HasExited) { Stop-Process -Id $script:Target.Id -Force -ErrorAction SilentlyContinue }
    $script:Target = $null
    Move-PointerAway
}
# Puts the other program in front and the keyboard in one of its controls, by clicking it
# for real, with its fields empty.
function Set-TargetFocus([string]$Control) {
    $handle = [IntPtr]$script:Target.MainWindowHandle
    $window = $script:Element::FromHandle($handle)
    foreach ($name in 'user', 'pass') {
        $box = $window.FindFirst($script:Tree::Descendants, (New-Object Windows.Automation.PropertyCondition ($script:Element::AutomationIdProperty), $name))
        $box.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('')
    }
    Start-Sleep -Milliseconds 200
    Clear-Typed
    $leftDown = 0x0002
    $leftUp = 0x0004
    $deadline = (Get-Date).AddSeconds(10)
    do {
        [NwWindow]::mouse_event(0, 0, 0, 0, [UIntPtr]::Zero)
        [NwWindow]::SetForegroundWindow($handle) | Out-Null
        Start-Sleep -Milliseconds 300
        $wanted = $window.FindFirst($script:Tree::Descendants, (New-Object Windows.Automation.PropertyCondition ($script:Element::AutomationIdProperty), $Control))
        $place = $wanted.Current.BoundingRectangle
        [NwWindow]::SetCursorPos([int]($place.Left + $place.Width / 2), [int]($place.Top + $place.Height / 2)) | Out-Null
        if ($Control -ne 'button') {
            [NwWindow]::mouse_event($leftDown, 0, 0, 0, [UIntPtr]::Zero)
            [NwWindow]::mouse_event($leftUp, 0, 0, 0, [UIntPtr]::Zero)
        } else {
            # A button that is clicked does what it does. This one is given the keyboard.
            $wanted.SetFocus()
        }
        Start-Sleep -Milliseconds 300
        if ((Get-Date) -gt $deadline) { throw 'The other program could not be put in front.' }
    } while ([NwWindow]::GetForegroundWindow() -ne $handle -or -not $wanted.Current.HasKeyboardFocus)
    Move-PointerAway
}
# What is in the other program's fields: the username, a bar, and the password. The other
# program writes the file as its fields change, which may be at this very moment: it is
# read without keeping the other from it, and read again where the two did meet.
function Get-Typed {
    foreach ($try in 1..40) {
        try {
            $stream = New-Object IO.FileStream $typedFile, ([IO.FileMode]::Open), ([IO.FileAccess]::Read), ([IO.FileShare]::ReadWrite)
            try { return (New-Object IO.StreamReader $stream).ReadToEnd() } finally { $stream.Dispose() }
        } catch { Start-Sleep -Milliseconds 50 }
    }
    throw 'What the other program holds could not be read.'
}
# Says that the other program's fields are empty, which is what it is about to make them.
function Clear-Typed {
    foreach ($try in 1..40) {
        try { [IO.File]::WriteAllText($typedFile, '|'); return } catch { Start-Sleep -Milliseconds 50 }
    }
    throw 'What the other program holds could not be written.'
}
# Presses the shortcut, as a hand does: Ctrl, Alt and B, and lets go of them.
function Send-Shortcut {
    $up = 2
    foreach ($key in 0x11, 0x12, 0x42) { [NwKeys]::keybd_event($key, 0, 0, [UIntPtr]::Zero) }
    Start-Sleep -Milliseconds 60
    foreach ($key in 0x42, 0x12, 0x11) { [NwKeys]::keybd_event($key, 0, $up, [UIntPtr]::Zero) }
}
# Whether the window that asks which login to type is on the screen.
function Test-Asking { [bool](Find 'TypingInto') -and (Test-Shown 'TypingInto') }
# A picture of that window, which is not the app's main one.
function Save-Asking([string]$Name) {
    if (-not $env:NW_RENDER_DIR) { return }
    $shown = Find 'TypingInto'
    $walker = [Windows.Automation.TreeWalker]::RawViewWalker
    while ($shown -and $shown.Current.NativeWindowHandle -eq 0) { $shown = $walker.GetParent($shown) }
    while ($shown -and [NwWindow]::GetParent([IntPtr]$shown.Current.NativeWindowHandle) -ne [IntPtr]::Zero) { $shown = $walker.GetParent($shown) }
    if ($shown) { Save-Picture $Name ([IntPtr]$shown.Current.NativeWindowHandle) }
}
# Makes a login in the app, as its user does, with the address that says which windows
# it is typed into.
function New-Login([string]$Name, [string]$Username, [string]$Secret, [string]$Address, [switch]$Guarded) {
    Invoke-Pressed 'NewButton'
    Wait-Until 'the kinds there are to make' { Find 'NewLogin' } 10
    Invoke-Pressed 'NewLogin'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New login' } 15
    Set-Typed 'Field0' $Username
    Set-Typed 'EditorName' $Name
    Set-Typed 'Field1' $Secret
    Set-Typed 'Field3' $Address
    if ($Guarded) { Invoke-Pressed 'EditorReprompt' }
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until "the login '$Name' saved" { -not (Find 'Save') -and ((Get-Listed 'Items') -contains $Name) } 30
}
function Show-Setting {
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Find $setting } 10
    Show-Control $setting
}
function Show-Vault {
    Select-Listed 'Places' 'All items' 'Place*'
    Wait-Until 'the vault again' { Test-Shown 'Items' } 10
}

try {
    Invoke-Test $Platform $Configuration {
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

        Step 'making logins that say which windows they are typed into'
        New-Login 'Typing one' 'one' 'first-secret' 'apptitle://NW Typing Test'
        New-Login 'Typing two' 'two' 'second-secret' 'apptitle://Typing Pair'
        New-Login 'Typing three' 'three' 'third-secret' 'apptitle://typing pair'
        New-Login 'Typing guarded' 'guard' 'guarded-secret' 'apptitle://Guarded Window' -Guarded

        Step 'pressing the shortcut where logins are not typed, which does nothing'
        Start-Target 'NW Typing Test - Sign in'
        Set-TargetFocus 'user'
        Send-Shortcut
        Start-Sleep -Seconds 3
        Assert-Equal (Get-Typed) '|' 'What was typed while the setting is off'
        Assert-True (-not (Test-Asking)) 'and nothing is asked'

        Step 'turning it on in the settings'
        Show-Setting
        Assert-True (-not (Test-Ticked $setting)) 'logins are not typed into other programs unless that is turned on'
        Invoke-Pressed $setting
        Wait-Until 'the switch, turned on' { Test-Ticked $setting } 10
        Assert-True ((Get-Said 'SettingAutotypeNote') -like '*Ctrl+Alt+B*apptitle://*') "the settings say how it is used: $(Get-Said 'SettingAutotypeNote')"
        Assert-True (-not (Find 'SettingAutotypeTaken')) 'Windows gave the app the shortcut'
        Show-Control $setting
        Save-Picture 'settings-typing'

        Step 'the one login for a window, typed without asking where the cursor is in a text field'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the login typed' { (Get-Typed) -eq 'one|first-secret' } 20
        Assert-True (-not (Test-Asking)) 'nothing was asked'
        Assert-Equal ([NwWindow]::GetForegroundWindow()) ([IntPtr]$script:Target.MainWindowHandle) 'The window in front afterwards, which is the one that was typed into'

        Step 'the cursor in the field for the password, where the password alone is typed'
        Set-TargetFocus 'pass'
        Send-Shortcut
        Wait-Until 'the password typed' { (Get-Typed) -eq '|first-secret' } 20

        Step 'the cursor in no text field, where the app asks first'
        Set-TargetFocus 'button'
        Send-Shortcut
        Wait-Until 'the window that asks which login' { Test-Asking } 20
        Assert-True ((Get-Said 'TypingInto') -like '*NW Typing Test - Sign in*') "it says which window it is for: $(Get-Said 'TypingInto')"
        Assert-True ((Get-Reported 'TypingCaution') -like '*text field*') "and why it asks: $(Get-Reported 'TypingCaution')"
        Assert-Equal ((Get-Listed 'TypingLogins') -join ', ') 'Typing one' 'The logins offered, which is the one for the window'
        Save-Asking 'typing-caution'
        Invoke-Pressed 'TypingCancel'
        Wait-Until 'the window to go' { -not (Test-Asking) } 10
        Start-Sleep -Seconds 1
        Assert-Equal (Get-Typed) '|' 'What was typed after saying no'

        Step 'two logins for a window, of which one is chosen'
        Start-Target 'Typing Pair'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the window that asks which login' { Test-Asking } 20
        Assert-Equal ((Get-Listed 'TypingLogins') -join ', ') 'Typing three, Typing two' 'The logins offered, which are the two for the window'
        Assert-True (-not (Find 'TypingCaution')) 'nothing about the window is cautioned against'
        Save-Asking 'typing-choose'
        Select-Listed 'TypingLogins' 'Typing two'
        Invoke-Pressed 'TypingLogin'
        Wait-Until 'the chosen login typed' { (Get-Typed) -eq 'two|second-secret' } 20
        Assert-True (-not (Test-Asking)) 'the window that asked is gone'

        Step 'looking for another login, and typing its password only'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the window that asks which login' { Test-Asking } 20
        Set-Typed 'TypingSearch' 'typing one'
        Wait-Until 'the login that was looked for' { ((Get-Listed 'TypingLogins') -join ', ') -eq 'Typing one' } 10
        Set-Typed 'TypingSearch' 'no such login anywhere'
        Wait-Until 'word that nothing was found' { (Get-Said 'TypingEmpty') -like 'No login found*' } 10
        Assert-True (-not (Test-Enabled 'TypingLogin')) 'there is nothing to type'
        Set-Typed 'TypingSearch' 'typing one'
        Wait-Until 'the login that was looked for' { ((Get-Listed 'TypingLogins') -join ', ') -eq 'Typing one' } 10
        Invoke-Pressed 'TypingPassword'
        Wait-Until 'the password typed where the cursor was' { (Get-Typed) -eq 'first-secret|' } 20

        Step 'a window there is no login for, where one is looked for'
        Start-Target 'Some other program'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the window that asks which login' { Test-Asking } 20
        Assert-True ((Get-Said 'TypingEmpty') -like 'No login is set up for this window*') "it says that there is none: $(Get-Said 'TypingEmpty')"
        Set-Typed 'TypingSearch' 'typing three'
        Wait-Until 'the login that was looked for' { ((Get-Listed 'TypingLogins') -join ', ') -eq 'Typing three' } 10
        Invoke-Pressed 'TypingUsername'
        Wait-Until 'the username typed' { (Get-Typed) -eq 'three|' } 20

        Step 'a login that asks for the master password before it is typed'
        Start-Target 'Guarded Window'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the master password asked for' { Find 'TypingMasterPassword' } 20
        Assert-True ((Get-Said 'TypingAskedFor') -like '*Typing guarded*master password*') "it says which login asks: $(Get-Said 'TypingAskedFor')"
        Save-Asking 'typing-password'
        Set-Typed 'TypingMasterPassword' 'not the master password'
        Invoke-Pressed 'TypingSubmit'
        Wait-Until 'word that it was not the one' { (Get-Reported 'TypingWrong') -like '*not the master password*' } 60
        Assert-Equal (Get-Typed) '|' 'What was typed for a wrong master password'
        Set-Typed 'TypingMasterPassword' $password
        Invoke-Pressed 'TypingSubmit'
        Wait-Until 'the guarded login typed' { (Get-Typed) -eq 'guard|guarded-secret' } 60
        Assert-True (-not (Test-Asking)) 'the window that asked is gone'

        Step 'a locked vault, which is unlocked first and then types'
        Show-Vault
        Invoke-Pressed 'AccountButton'
        Wait-Until 'the account''s menu' { Find 'AccountLock' } 10
        Invoke-Pressed 'AccountLock'
        Wait-Until 'the locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
        Start-Target 'NW Typing Test'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the app in front, at its lock screen' { Test-InFront } 20
        Wait-Until 'word of what waits for the vault' { (Get-Reported 'WaitingBar') -like '*type a login*NW Typing Test*' } 10
        Save-Picture 'typing-waiting'
        Assert-Equal (Get-Typed) '|' 'What was typed while the vault is locked'
        Set-Typed 'Password' $password
        Invoke-Pressed 'Submit'
        Wait-Until 'the login typed once the vault is open' { (Get-Typed) -eq 'one|first-secret' } 60
        Assert-Equal ([NwWindow]::GetForegroundWindow()) ([IntPtr]$script:Target.MainWindowHandle) 'The window in front afterwards'

        Step 'turning it off again, after which the shortcut does nothing'
        Stop-Target
        Wait-Until 'the open vault' { Find 'Items' } 30
        Show-Setting
        Invoke-Pressed $setting
        Wait-Until 'the switch, turned off' { -not (Test-Ticked $setting) } 10
        Start-Target 'NW Typing Test'
        Set-TargetFocus 'user'
        Send-Shortcut
        Start-Sleep -Seconds 3
        Assert-Equal (Get-Typed) '|' 'What was typed once the setting is off again'
        Assert-True (-not (Test-Asking)) 'and nothing is asked'
        Stop-Target
    } $null
} finally {
    Stop-Target
    Remove-Item -LiteralPath $typedFile, $targetFile -Force -ErrorAction SilentlyContinue
}
Write-Host 'A login is typed into another program''s window: at once where it is the one for the window, after asking where there is a choice or a reason to, with the master password where the login asks for it, and after unlocking where the vault was locked.'
