# The tests of typing a login into another program's window: the setting for it and its
# shortcut, the panel that lists what the login for a window has and types one of them at a
# click, without taking the keyboard from the window that is typed into; the window that
# asks which login is meant where there is a choice; a login that asks for the master
# password; a vault that is locked when the shortcut is pressed; and another shortcut.
# And the window a login's code is offered in, once a browser's extension had the login
# filled in at a page that had no field for the code: that it shows the code without
# taking the keyboard, types it and copies it, by its buttons and by their shortcuts.
#
# The other program is a window these tests make, in a process of its own, with a field for
# a username, one for a password and a button, of the kind that says what each of them is
# to whatever asks. It writes what is in its fields to a file, which is how the tests read
# what was typed. The shortcut is pressed for real, the fields are clicked into for real,
# and what the app types is typed for real, into whatever is in front: so, unlike the rest
# of the tests, these take the keyboard and the mouse of the machine they run on while
# they run.
#
# Which logins are for a window, what a login has to type and when the user is asked which
# login they mean are the core's to say, and are tested there without a desktop. What is
# tested here is that the app does what the core says: with the right window, where the
# cursor is, and nowhere else.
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
  [DllImport("user32.dll")] public static extern short GetAsyncKeyState(int key);
  [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr window);
}
"@
# A key that makes a command of whatever is typed with it, and that something left held,
# is let go of before anything is tried: Shift, Ctrl, Alt, either Windows key. A virtual
# machine's window that loses the keyboard in the middle of a shortcut leaves one so, and
# nothing these tests type would then arrive as it was typed. Alt goes with a key that is
# no key pressed first, so that letting go of it does not open the menu of whatever
# window is in front.
foreach ($key in 0x10, 0x11, 0x5B, 0x5C, 0x12) {
    if ([NwKeys]::GetAsyncKeyState($key) -band 0x8000) {
        Write-Host ("A key was held before the tests began, and is let go of: 0x{0:X2}" -f $key)
        if ($key -eq 0x12) {
            [NwKeys]::keybd_event(0xE8, 0, 0, [UIntPtr]::Zero)
            [NwKeys]::keybd_event(0xE8, 0, 2, [UIntPtr]::Zero)
        }
        [NwKeys]::keybd_event([byte]$key, 0, 2, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 100
    }
}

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
# Clicks something for real, in the middle of it, and takes the pointer away again.
function Invoke-Clicked($Control) {
    $place = $Control.Current.BoundingRectangle
    [NwWindow]::SetCursorPos([int]($place.Left + $place.Width / 2), [int]($place.Top + $place.Height / 2)) | Out-Null
    Start-Sleep -Milliseconds 100
    [NwWindow]::mouse_event(0x0002, 0, 0, 0, [UIntPtr]::Zero)
    [NwWindow]::mouse_event(0x0004, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 300
    Move-PointerAway
}
function Find-InTarget([string]$Control) {
    $window = $script:Element::FromHandle([IntPtr]$script:Target.MainWindowHandle)
    $window.FindFirst($script:Tree::Descendants, (New-Object Windows.Automation.PropertyCondition ($script:Element::AutomationIdProperty), $Control))
}
# Puts the other program in front and the keyboard in one of its controls, by clicking it
# for real. Its fields are emptied first, unless they are to be kept as they are.
function Set-TargetFocus([string]$Control, [switch]$Keep) {
    $handle = [IntPtr]$script:Target.MainWindowHandle
    if (-not $Keep) {
        foreach ($name in 'user', 'pass') {
            (Find-InTarget $name).GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue('')
        }
        Start-Sleep -Milliseconds 200
        Clear-Typed
    }
    $deadline = (Get-Date).AddSeconds(10)
    do {
        [NwWindow]::mouse_event(0, 0, 0, 0, [UIntPtr]::Zero)
        [NwWindow]::SetForegroundWindow($handle) | Out-Null
        Start-Sleep -Milliseconds 300
        $wanted = Find-InTarget $Control
        Invoke-Clicked $wanted
        if ((Get-Date) -gt $deadline) { throw 'The other program could not be put in front.' }
    } while ([NwWindow]::GetForegroundWindow() -ne $handle -or -not $wanted.Current.HasKeyboardFocus)
}
function Test-TargetInFront { [NwWindow]::GetForegroundWindow() -eq [IntPtr]$script:Target.MainWindowHandle }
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
# Clicks the button that types one of the things the login has, by its place in the list,
# for real: with the pointer, as its user does. The list is a window that is not to take
# the keyboard, which is what a real click finds out and a press through UI Automation
# does not.
function Invoke-Type([int]$At) {
    $button = Need "TypingType$At"
    if (-not $button.Current.IsEnabled) { throw "The button that types what is at $At cannot be used just now." }
    Invoke-Clicked $button
}
# Notepad, as it is in Windows 11, which is where a login typed all at once arrived with its
# characters taken for one another: it takes in one character at a time, and no faster.
# It is opened on a file of the tests' own, typed into, and left as it was found: what was
# typed is taken out, the file saved, its tab closed, and the window closed only if this
# opened it, the way its user closes it, so that whatever other tabs it has are kept.
$script:Notepad = $null
$script:NotepadBox = $null
$script:NotepadWasRunning = $false
$notepadFile = Join-Path ([IO.Path]::GetTempPath()) "nw-typing-note-$stamp.txt"
function Start-Notepad {
    [IO.File]::WriteAllText($notepadFile, '')
    $script:NotepadWasRunning = [bool](Get-Process Notepad -ErrorAction SilentlyContinue)
    Start-Process notepad.exe -ArgumentList "`"$notepadFile`""
    $deadline = (Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 300
        $script:Notepad = Get-Process Notepad -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowTitle -like "nw-typing-note-$stamp*" } | Select-Object -First 1
    } while (-not $script:Notepad -and (Get-Date) -lt $deadline)
    if (-not $script:Notepad) { return $false }
    $window = $script:Element::FromHandle([IntPtr]$script:Notepad.MainWindowHandle)
    foreach ($part in $window.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
        $pattern = $null
        if ($part.Current.ClassName -like 'RichEdit*' -and $part.TryGetCurrentPattern([Windows.Automation.TextPattern]::Pattern, [ref]$pattern)) {
            $script:NotepadBox = $part
            return $true
        }
    }
    # A Notepad of another make: closed again, and not typed into.
    Stop-Notepad
    $false
}
function Get-NotepadText {
    $script:NotepadBox.GetCurrentPattern([Windows.Automation.TextPattern]::Pattern).DocumentRange.GetText(-1).TrimEnd("`r", "`n")
}
function Set-NotepadFocus {
    $handle = [IntPtr]$script:Notepad.MainWindowHandle
    $deadline = (Get-Date).AddSeconds(10)
    do {
        [NwWindow]::mouse_event(0, 0, 0, 0, [UIntPtr]::Zero)
        [NwWindow]::SetForegroundWindow($handle) | Out-Null
        Start-Sleep -Milliseconds 300
        Invoke-Clicked $script:NotepadBox
        if ((Get-Date) -gt $deadline) { throw 'Notepad could not be put in front.' }
    } while ([NwWindow]::GetForegroundWindow() -ne $handle)
}
function Wait-NotepadText([string]$What, [string]$Text) {
    try { Wait-Until $What { (Get-NotepadText) -ceq $Text } 30 } catch { throw "$($_.Exception.Message) What is there: [$(Get-NotepadText)]." }
}
function Stop-Notepad {
    if ($script:Notepad -and -not $script:Notepad.HasExited) {
        if ($script:NotepadBox) {
            try {
                Set-NotepadFocus
                # Everything selected and taken out, the file saved, and its tab closed.
                foreach ($keys in @(0x11, 0x41), @(0x2E), @(0x11, 0x53), @(0x11, 0x57)) {
                    Send-Shortcut ([byte[]]$keys)
                    Start-Sleep -Milliseconds 700
                }
            } catch {}
        }
        $script:Notepad.Refresh()
        if (-not $script:NotepadWasRunning -and -not $script:Notepad.HasExited) { $script:Notepad.CloseMainWindow() | Out-Null }
    }
    $script:Notepad = $null
    $script:NotepadBox = $null
    Remove-Item -LiteralPath $notepadFile -Force -ErrorAction SilentlyContinue
    Move-PointerAway
}
# Waits for the other program's fields to hold something, and says what they hold if they
# never do.
function Wait-Typed([string]$What, [scriptblock]$Is, [int]$Seconds = 20) {
    try { Wait-Until $What $Is $Seconds } catch { throw "$($_.Exception.Message) What is there: [$(Get-Typed)]." }
}
# Presses a shortcut, as a hand does: its keys one after the other, and lets go of them.
# Ctrl, Alt and B unless others are given, by the numbers Windows knows the keys by.
function Send-Shortcut([byte[]]$Keys = @(0x11, 0x12, 0x42)) {
    $up = 2
    foreach ($key in $Keys) { [NwKeys]::keybd_event($key, 0, 0, [UIntPtr]::Zero) }
    Start-Sleep -Milliseconds 60
    [array]::Reverse($Keys)
    foreach ($key in $Keys) { [NwKeys]::keybd_event($key, 0, $up, [UIntPtr]::Zero) }
}
# Whether the window that asks which login is meant is on the screen, and whether the one
# that lists what a login has is.
function Test-Asking { [bool](Find 'TypingInto') -and (Test-Shown 'TypingInto') }
function Test-Listing { [bool](Find 'TypingPanelLogin') -and (Test-Shown 'TypingPanelLogin') }
# The window something is in, which is not the app's main one.
function Find-WindowOf([string]$Id) {
    $shown = Find $Id
    $walker = [Windows.Automation.TreeWalker]::RawViewWalker
    while ($shown -and $shown.Current.NativeWindowHandle -eq 0) { $shown = $walker.GetParent($shown) }
    while ($shown -and [NwWindow]::GetParent([IntPtr]$shown.Current.NativeWindowHandle) -ne [IntPtr]::Zero) { $shown = $walker.GetParent($shown) }
    $shown
}
# A picture of that window.
function Save-WindowOf([string]$Id, [string]$Name) {
    if (-not $env:NW_RENDER_DIR) { return }
    $shown = Find-WindowOf $Id
    if ($shown) { Save-Picture $Name ([IntPtr]$shown.Current.NativeWindowHandle) }
}
# What the panel lists: each thing by its name and what is shown of it.
function Get-ListedFields {
    $rows = @()
    for ($at = 0; Find "TypingFieldLabel$at"; $at++) {
        $rows += (Get-Said "TypingFieldLabel$at") + '=' + (Get-Said "TypingFieldValue$at")
    }
    $rows -join '; '
}
# Makes a login in the app, as its user does, with the address that says which windows
# it is for, and where they are given an authenticator key and a field of its own.
function New-Login([string]$Name, [string]$Username, [string]$Secret, [string]$Address, [string]$Key, [string]$FieldName, [string]$FieldValue, [switch]$Guarded) {
    Invoke-Pressed 'NewButton'
    Wait-Until 'the kinds there are to make' { Find 'NewLogin' } 10
    Invoke-Pressed 'NewLogin'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New login' } 15
    Set-Typed 'Field0' $Username
    Set-Typed 'EditorName' $Name
    Set-Typed 'Field1' $Secret
    if ($Key) { Set-Typed 'Field2' $Key }
    Set-Typed 'Field3' $Address
    if ($FieldName) {
        Invoke-Pressed 'AddField'
        Wait-Until 'a field of its own' { Find 'Field4.Name' } 10
        Set-Typed 'Field4.Name' $FieldName
        Set-Typed 'Field4' $FieldValue
    }
    if ($Guarded) { Invoke-Pressed 'EditorReprompt' }
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until "the login '$Name' saved" { -not (Find 'Save') -and ((Get-Listed 'Items') -contains $Name) } 30
}
# Asks the app what a browser's extension asks it, the way a browser does: by starting nw,
# which came with the app, as the extension's program, and handing it the question with
# its length before it. Gives what nw answers.
function Get-AskedAsBrowser([hashtable]$Asked) {
    $nw = Join-Path (Split-Path $script:AppPath) 'bin\nw.exe'
    $start = New-Object Diagnostics.ProcessStartInfo $nw, 'chrome-extension://nmpblgficjcbknpbmeepfeicceocbkcj/'
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.CreateNoWindow = $true
    $run = [Diagnostics.Process]::Start($start)
    try {
        $Asked.protocol = 1
        $said = [Text.Encoding]::UTF8.GetBytes(($Asked | ConvertTo-Json -Depth 6 -Compress))
        $to = $run.StandardInput.BaseStream
        $to.Write([BitConverter]::GetBytes([int]$said.Length), 0, 4)
        $to.Write($said, 0, $said.Length)
        $to.Flush()
        $from = $run.StandardOutput.BaseStream
        $take = {
            param([int]$Count)
            $taken = New-Object byte[] $Count
            for ($at = 0; $at -lt $Count; ) {
                $read = $from.Read($taken, $at, $Count - $at)
                if ($read -le 0) { throw 'nw ended before it had answered.' }
                $at += $read
            }
            , $taken
        }
        $length = [BitConverter]::ToInt32((& $take 4), 0)
        $answer = [Text.Encoding]::UTF8.GetString((& $take $length)) | ConvertFrom-Json
        $to.Close()
        [void]$run.WaitForExit(10000)
        $answer
    } finally {
        if (-not $run.HasExited) { $run.Kill() }
    }
}
# Whether a code is offered, in its window, and what that window shows of it.
function Test-Offering { [bool](Find 'CodePanelCode') -and (Test-Shown 'CodePanelCode') }
function Show-Setting {
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Find $setting } 10
    Show-Control $setting
}
function Show-Vault {
    Select-Listed 'Places' 'All items' 'Place*'
    Wait-Until 'the vault again' { Test-Shown 'Items' } 10
}

# A password with what a keyboard's layout would get wrong were it typed key by key: signs,
# a space, a letter with an accent and one of another script. Each is typed as itself.
$odd = 'S3cret! p@ss #%&*()[]{}<>=+~;:,./?^' + [char]0x00E9 + [char]0x6F22
$dots = ([string][char]0x2022) * 8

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

        Step 'making logins that say which windows they are for'
        New-Login 'Typing one' 'one' $odd 'apptitle://NW Typing Test' -Key 'JBSWY3DPEHPK3PXP' -FieldName 'Domain' -FieldValue 'CORP'
        New-Login 'Typing two' 'two' 'second-secret' 'apptitle://Typing Pair'
        New-Login 'Typing three' 'three' 'third-secret' 'apptitle://typing pair'
        New-Login 'Typing guarded' 'guard' 'guarded-secret' 'apptitle://Guarded Window' -Guarded
        New-Login 'Typing notes' 'test@example.com' 'boom.com moon S3cret!' 'apptitle://nw-typing-note'

        Step 'pressing the shortcut where logins are not typed, which does nothing'
        Start-Target 'NW Typing Test - Sign in'
        Set-TargetFocus 'user'
        Send-Shortcut
        Start-Sleep -Seconds 3
        Assert-True (-not (Test-Asking) -and -not (Test-Listing)) 'nothing is shown'
        Assert-Equal (Get-Typed) '|' 'What was typed while the setting is off'

        Step 'turning it on in the settings'
        Show-Setting
        Assert-True (-not (Test-Ticked $setting)) 'logins are not typed into other programs unless that is turned on'
        Invoke-Pressed $setting
        Wait-Until 'the switch, turned on' { Test-Ticked $setting } 10
        Assert-True ((Get-Said 'SettingAutotypeShortcut') -like '*Ctrl+Alt+B*') "the shortcut is Bitwarden's until another is chosen: $(Get-Said 'SettingAutotypeShortcut')"
        Assert-True ((Get-Said 'SettingAutotypeNote') -like '*panel*row*number*remembered for that window*') "the settings say how it is used: $(Get-Said 'SettingAutotypeNote')"
        Assert-True (-not (Find 'SettingAutotypeTaken')) 'Windows gave the app the shortcut'
        Show-Control 'SettingAutotypeShortcut'
        Save-Picture 'settings-typing'

        Step 'the one login for a window, listed beside it without the window losing the keyboard'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'what the login has, listed' { Test-Listing } 20
        Assert-Equal (Get-Said 'TypingPanelLogin') 'Typing one' 'The login that is listed'
        Assert-Equal (Get-ListedFields) "User name=one; Password=$dots; One-time code=$dots; Domain=CORP" 'What it has, with nothing secret shown'
        Assert-True (-not (Test-Asking)) 'nothing was asked'
        Start-Sleep -Milliseconds 600
        Assert-True (Test-TargetInFront) 'the other program is still the one in front'
        Assert-True ((Find-InTarget 'user').Current.HasKeyboardFocus) 'and the cursor is where it was'
        Assert-Equal (Get-Typed) '|' 'What was typed by the shortcut alone, which is nothing'
        Assert-Equal ((0..3 | ForEach-Object { Get-Said "TypingFieldKey$_" }) -join ', ') 'Ctrl+Alt+1, Ctrl+Alt+2, Ctrl+Alt+3, Ctrl+Alt+4' 'The keys each thing is typed with from the keyboard, written out beside it'
        Assert-True (-not (Find 'TypingPanelHint')) 'the list says nothing more: how it is used is said in the settings'
        Save-WindowOf 'TypingPanelLogin' 'typing-panel'

        Step 'typing one thing at a time, each where the cursor is'
        Invoke-Type 0
        Wait-Typed 'the user name typed' { (Get-Typed) -eq 'one|' } 20
        Set-TargetFocus 'pass' -Keep
        Invoke-Type 1
        Wait-Typed 'the password typed, every character as itself' { (Get-Typed) -eq "one|$odd" } 20
        Assert-True (Test-Listing) 'the list stays for the next thing'

        Step 'the keyboard staying where it is while the list is clicked in'
        Set-TargetFocus 'user'
        Invoke-Type 0
        Wait-Typed 'the user name typed' { (Get-Typed) -eq 'one|' } 20
        Assert-True (Test-TargetInFront) 'the other program is still the one in front'
        Assert-True ((Find-InTarget 'user').Current.HasKeyboardFocus) 'and the cursor is still in its field'
        # Twice over, it is typed twice, where the cursor went on to.
        Invoke-Type 0
        Wait-Typed 'the user name typed a second time, after the first' { (Get-Typed) -eq 'oneone|' } 20

        Step 'a one-time code and a field of the login''s own'
        Set-TargetFocus 'user'
        Invoke-Type 2
        Wait-Typed 'the code of the moment typed' { (Get-Typed) -match '^\d{6}\|$' } 20
        Set-TargetFocus 'user'
        Invoke-Type 3
        Wait-Typed 'the field typed' { (Get-Typed) -eq 'CORP|' } 20

        Step 'another window in front, where nothing is typed'
        Set-TargetFocus 'user'
        Send-CameBack
        Wait-Until 'the app in front' { Test-InFront } 10
        Wait-Until 'the buttons not to be used' { -not (Test-Enabled 'TypingType0') } 10
        Wait-Until 'the list saying what to do' { (Get-Said 'TypingPanelHint') -like '*Click into*NW Typing Test - Sign in*' } 10
        Save-WindowOf 'TypingPanelLogin' 'typing-panel-away'
        Set-TargetFocus 'user'
        Wait-Until 'the buttons to be used again' { Test-Enabled 'TypingType0' } 10
        Wait-Until 'the list saying nothing again' { -not (Find 'TypingPanelHint') } 10

        Step 'typing from the keyboard, and putting the list away with it'
        # The keys of the shortcut with the digit of a place: Ctrl, Alt and 1, then 2.
        Set-TargetFocus 'user'
        Send-Shortcut @(0x11, 0x12, 0x31)
        Wait-Typed 'the user name typed by its keys' { (Get-Typed) -eq 'one|' } 20
        Set-TargetFocus 'pass' -Keep
        Send-Shortcut @(0x11, 0x12, 0x32)
        Wait-Typed 'the password typed by its keys' { (Get-Typed) -eq "one|$odd" } 20
        Assert-True (Test-TargetInFront) 'the other program is still the one in front'
        # The shortcut itself, pressed again in that window, puts the list away, and
        # pressed once more brings it back.
        Send-Shortcut
        Wait-Until 'the list put away' { -not (Test-Listing) } 10
        Start-Sleep -Seconds 1
        Assert-Equal (Get-Typed) "one|$odd" 'What is there after the list was put away, which is what was there'
        Send-Shortcut @(0x11, 0x12, 0x31)
        Start-Sleep -Seconds 2
        Assert-Equal (Get-Typed) "one|$odd" 'What a place''s keys type while there is no list, which is nothing'
        Send-Shortcut
        Wait-Until 'the list again' { Test-Listing } 20

        Step 'being done with it, and the other window going'
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'the list to go' { -not (Test-Listing) } 10
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the list again' { Test-Listing } 20
        Stop-Target
        Wait-Until 'the list to go with the window it was for' { -not (Test-Listing) } 10

        Step 'Notepad, which takes in one character at a time'
        if (Start-Notepad) {
            Set-NotepadFocus
            Send-Shortcut
            Wait-Until 'what the login for the file has, listed' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing notes' } 20
            # The shortcut has Alt in it, and its last key never reaches Notepad: Windows
            # hands it to the app. Notepad is left having seen Alt go down and come up
            # with nothing between, which by itself puts the keyboard in its menu bar,
            # and it does that with Ctrl held too when Alt is let go of first, as it is
            # here. What was typed next then went to the menu, where a letter is a
            # command. The app sees to it that the keyboard stays in the text.
            Start-Sleep -Milliseconds 500
            Assert-True $script:NotepadBox.Current.HasKeyboardFocus 'the keyboard is still in the text, and not in Notepad''s menu, after the shortcut'
            Invoke-Type 0
            Wait-NotepadText 'the address typed into Notepad, every character as itself' 'test@example.com'
            Invoke-Type 1
            Wait-NotepadText 'the password typed after it, every character as itself' 'test@example.comboom.com moon S3cret!'
            # And again, a few times over: what Notepad got wrong, it got wrong some of
            # the time. NW_TYPING_ROUNDS has it tried more often.
            $rounds = if ($env:NW_TYPING_ROUNDS) { [int]$env:NW_TYPING_ROUNDS } else { 3 }
            foreach ($round in 1..$rounds) {
                Set-NotepadFocus
                Send-Shortcut ([byte[]]@(0x11, 0x41))
                Send-Shortcut ([byte[]]@(0x2E))
                Start-Sleep -Milliseconds 300
                Invoke-Type 1
                Wait-NotepadText "the password typed by itself, at try $round" 'boom.com moon S3cret!'
                Invoke-Type 0
                Wait-NotepadText "the address typed after it, at try $round" 'boom.com moon S3cret!test@example.com'
            }
            # The keys of a row have Alt in them as well, and are let go of the same way.
            Set-NotepadFocus
            Send-Shortcut ([byte[]]@(0x11, 0x41))
            Send-Shortcut ([byte[]]@(0x2E))
            Start-Sleep -Milliseconds 300
            Send-Shortcut @(0x11, 0x12, 0x31)
            Wait-NotepadText 'the address typed by the keys of its row' 'test@example.com'
            Assert-True $script:NotepadBox.Current.HasKeyboardFocus 'the keyboard is still in the text after the keys of a row'
            # And where a menu does have the keyboard, nothing is typed into it: Alt by
            # itself hands Notepad's menu bar the keyboard, as anyone may have done.
            Send-Shortcut ([byte[]]@(0x12))
            Wait-Until 'the keyboard in Notepad''s menu bar' { -not $script:NotepadBox.Current.HasKeyboardFocus } 10
            Invoke-Type 1
            Start-Sleep -Seconds 2
            Assert-Equal (Get-NotepadText) 'test@example.com' 'What is in Notepad after a menu was typed at, which is what was there'
            Assert-True (-not $script:NotepadBox.Current.HasKeyboardFocus) 'the menu still has the keyboard: nothing went to it'
            Send-Shortcut ([byte[]]@(0x1B))
            Wait-Until 'the keyboard back in the text' { $script:NotepadBox.Current.HasKeyboardFocus } 10
            Invoke-Pressed 'TypingPanelClose'
            Wait-Until 'the list to go' { -not (Test-Listing) } 10
            Stop-Notepad
        } else {
            Write-Host '  (the Notepad of this Windows is not the one that takes in a character at a time, and was not typed into)'
        }

        Step 'two logins for a window, of which one is chosen'
        Start-Target 'Typing Pair'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the window that asks which login' { Test-Asking } 20
        Assert-True ((Get-Said 'TypingInto') -like '*Typing Pair*') "it says which window it is for: $(Get-Said 'TypingInto')"
        Assert-Equal ((Get-Listed 'TypingLogins') -join ', ') 'Typing three, Typing two' 'The logins offered, which are the two for the window'
        Assert-True (-not (Find 'TypingCaution')) 'nothing about the window is cautioned against'
        Save-WindowOf 'TypingInto' 'typing-choose'
        Select-Listed 'TypingLogins' 'Typing two'
        Invoke-Pressed 'TypingChoose'
        Wait-Until 'what the chosen login has, listed' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing two' } 20
        Assert-True (-not (Test-Asking)) 'the window that asked is gone'
        Wait-Until 'the other program in front again, to be typed into' { Test-TargetInFront } 10
        Wait-Until 'the buttons to be used' { Test-Enabled 'TypingType0' } 10
        Invoke-Type 0
        Wait-Typed 'the user name of the chosen login typed' { (Get-Typed) -eq 'two|' } 20
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'the list to go' { -not (Test-Listing) } 10

        Step 'a window there is no login for, where one is looked for and remembered'
        Start-Target 'Some other program'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the window that asks which login' { Test-Asking } 20
        Assert-True ((Get-Said 'TypingEmpty') -like 'No login is set up for this window*') "it says that there is none: $(Get-Said 'TypingEmpty')"
        Assert-True (-not (Test-Enabled 'TypingChoose')) 'there is nothing to choose'
        Set-Typed 'TypingSearch' 'no such login anywhere'
        Wait-Until 'word that nothing was found' { (Get-Said 'TypingEmpty') -like 'No login found*' } 10
        Set-Typed 'TypingSearch' 'typing three'
        Wait-Until 'the login that was looked for' { ((Get-Listed 'TypingLogins') -join ', ') -eq 'Typing three' } 10
        # The login can be remembered for the window, by words the core offers: for a
        # title that names nothing but its program, the title. Not unless it is asked for.
        Assert-True (-not (Test-Ticked 'TypingRemember')) 'nothing is remembered unless that is ticked'
        Assert-Equal (Get-Said 'TypingRememberWords') 'Some other program' 'The words that are offered to remember the window by'
        Assert-True (-not (Test-Enabled 'TypingRememberWords')) 'which are not to be changed while it is not ticked'
        Invoke-Pressed 'TypingRemember'
        Wait-Until 'the words to be changed' { Test-Enabled 'TypingRememberWords' } 10
        # Words the window's title does not have would not be for this window.
        Set-Typed 'TypingRememberWords' 'not in its title'
        Invoke-Pressed 'TypingChoose'
        Wait-Until 'word that those words will not do' { Get-Reported 'TypingProblem' } 10
        Assert-True ((Test-Asking) -and -not (Test-Listing)) 'nothing is chosen with them'
        Save-WindowOf 'TypingInto' 'typing-remember'
        Set-Typed 'TypingRememberWords' 'other program'
        Invoke-Pressed 'TypingChoose'
        Wait-Until 'what it has, listed' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing three' } 20
        Wait-Until 'word that it was remembered' { (Get-Said 'TypingPanelRemembered') -like '*other program*' } 30
        Wait-Until 'the buttons to be used' { Test-Enabled 'TypingType1' } 10
        Invoke-Type 1
        Wait-Typed 'its password typed where the cursor was' { (Get-Typed) -eq 'third-secret|' } 20
        Save-WindowOf 'TypingPanelLogin' 'typing-remembered'
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'the list to go' { -not (Test-Listing) } 10
        # It is the login for the window now: asked for again, it is listed without a
        # question, and says nothing more of having been remembered.
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the remembered login, listed at once' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing three' } 20
        Assert-True (-not (Test-Asking)) 'nothing was asked'
        Assert-True (-not (Find 'TypingPanelRemembered')) 'nothing is said of remembering where nothing was remembered just now'
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'the list to go' { -not (Test-Listing) } 10

        Step 'saying no where a login is asked for, which types nothing'
        Start-Target 'Nothing for this one'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the window that asks which login' { Test-Asking } 20
        Invoke-Pressed 'TypingCancel'
        Wait-Until 'the window to go' { -not (Test-Asking) } 10
        Start-Sleep -Seconds 1
        Assert-True (-not (Test-Listing)) 'nothing is listed after saying no'
        Assert-Equal (Get-Typed) '|' 'What was typed after saying no'

        Step 'a login that asks for the master password before anything of it is typed'
        Start-Target 'Guarded Window'
        Set-TargetFocus 'user'
        Send-Shortcut
        Wait-Until 'the master password asked for' { Find 'TypingMasterPassword' } 20
        Assert-True ((Get-Said 'TypingAskedFor') -like '*Typing guarded*master password*') "it says which login asks: $(Get-Said 'TypingAskedFor')"
        Assert-True (-not (Test-Listing)) 'nothing is listed before it is given'
        Save-WindowOf 'TypingInto' 'typing-password'
        Set-Typed 'TypingMasterPassword' 'not the master password'
        Invoke-Pressed 'TypingSubmit'
        Wait-Until 'word that it was not the one' { (Get-Reported 'TypingWrong') -like '*not the master password*' } 60
        Assert-True (-not (Test-Listing)) 'nothing is listed for a wrong one'
        Set-Typed 'TypingMasterPassword' $password
        Invoke-Pressed 'TypingSubmit'
        Wait-Until 'what the guarded login has, listed' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing guarded' } 60
        Wait-Until 'the buttons to be used' { Test-Enabled 'TypingType0' } 10
        Invoke-Type 0
        Wait-Typed 'its user name typed' { (Get-Typed) -eq 'guard|' } 20
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'the list to go' { -not (Test-Listing) } 10

        Step 'a locked vault, which is unlocked first'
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
        Assert-True (-not (Test-Listing)) 'nothing is listed while the vault is locked'
        Set-Typed 'Password' $password
        Invoke-Pressed 'Submit'
        Wait-Until 'what the login has, listed once the vault is open' { (Test-Listing) -and (Get-Said 'TypingPanelLogin') -eq 'Typing one' } 60
        Wait-Until 'the other program in front again' { Test-TargetInFront } 10
        Wait-Until 'the buttons to be used' { Test-Enabled 'TypingType0' } 10
        Invoke-Type 0
        Wait-Typed 'the user name typed' { (Get-Typed) -eq 'one|' } 20
        # Locking the vault takes the list with it.
        Invoke-Pressed 'AccountButton'
        Wait-Until 'the account''s menu' { Find 'AccountLock' } 10
        Invoke-Pressed 'AccountLock'
        Wait-Until 'the list to go with the vault' { -not (Test-Listing) } 20
        Set-Typed 'Password' $password
        Invoke-Pressed 'Submit'
        Wait-Until 'the open vault' { Find 'Items' } 60

        Step 'a login a browser had filled in without its code, whose code is offered and typed'
        # Browsers are answered, which tells no browser of a test's files, and the login
        # is found by name, as the extension looks for one.
        $nw = Join-Path (Split-Path $script:AppPath) 'bin\nw.exe'
        & $nw settings set browser true | Out-Null
        Assert-Equal $LASTEXITCODE 0 'What nw says to having browsers answered'
        $page = 'https://nw-code.example/login'
        $found = Get-AskedAsBrowser @{ ask = 'logins'; page = $page; search = 'Typing one' }
        Assert-Equal $found.state 'unlocked' 'How the vault stands for a browser'
        $login = @($found.logins | Where-Object { $_.name -eq 'Typing one' })[0].id
        Assert-True ([bool]$login) 'the login is found by its name'
        Assert-True (-not (Test-Offering)) 'no code is offered before a login was filled in'
        Start-Target 'A browser - Sign in'
        Set-TargetFocus 'user'
        # The page has a field for a name and one for a password, and none for a code. It
        # says where on the screen the two are, as a browser measures: in the screen's
        # dots divided by how much the screen enlarges. They are where the other
        # program's own two fields are.
        $enlarged = [NwKeys]::GetDpiForWindow([IntPtr]$script:Target.MainWindowHandle) / 96
        $placed = {
            param([string]$Control)
            $at = (Find-InTarget $Control).Current.BoundingRectangle
            @{ x = [int]($at.Left / $enlarged); y = [int]($at.Top / $enlarged); width = [int]($at.Width / $enlarged); height = [int]($at.Height / $enlarged) }
        }
        $fill = @{
            ask = 'fill'; id = $login; page = $page; elsewhere = $true
            fields = @(
                @{ field = 0; kind = 'text'; shown = $true; editable = $true; screen = (& $placed 'user') },
                @{ field = 1; kind = 'password'; shown = $true; editable = $true; screen = (& $placed 'pass') }
            )
        }
        $filled = Get-AskedAsBrowser $fill
        Assert-Equal @($filled.fills).Count 2 'How many fields the browser is given something for'
        # The login has a code, which went nowhere: the app offers it, beside the fields
        # the login went into, in a window that leaves the keyboard where it was.
        Wait-Until 'the code to be offered' { Test-Offering } 20
        Assert-Equal (Get-Said 'CodePanelLogin') 'Typing one' 'Whose code is offered'
        $shown = Get-Said 'CodePanelCode'
        Assert-True ($shown -match '^\d{3} \d{3}$') "the code is shown, in two halves: $shown"
        Assert-Equal (@((Get-Said 'CodePanelCopyKey'), (Get-Said 'CodePanelTypeKey')) -join ', ') 'Ctrl+Alt+C, Ctrl+Alt+V' 'The keys that copy and type it, written out beside the buttons'
        # To the right of the two fields, level with the upper one, and not over them.
        $upper = (Find-InTarget 'user').Current.BoundingRectangle
        $lower = (Find-InTarget 'pass').Current.BoundingRectangle
        $panel = (Find-WindowOf 'CodePanelCode').Current.BoundingRectangle
        Write-Host "  the fields are at $([int]$upper.Left),$([int]$upper.Top) to $([int]$lower.Right),$([int]$lower.Bottom), the code at $([int]$panel.Left),$([int]$panel.Top)"
        Assert-True ($panel.Left -ge $lower.Right -and $panel.Left -le $lower.Right + 60 * $enlarged) 'the code is just to the right of the fields'
        Assert-True ([Math]::Abs($panel.Top - $upper.Top) -le 40 * $enlarged) 'and level with the top of them'
        Start-Sleep -Milliseconds 600
        Assert-True (Test-TargetInFront) 'the other program is still the one in front'
        Assert-True ((Find-InTarget 'user').Current.HasKeyboardFocus) 'and the cursor is where it was'
        Save-WindowOf 'CodePanelCode' 'code-panel'
        # Its button types it where the cursor is, and that is the end of the offer.
        Wait-Until 'the button that types it to be used' { Test-Enabled 'CodePanelType' } 10
        Invoke-Clicked (Need 'CodePanelType')
        Wait-Typed 'the code typed' { (Get-Typed) -match '^\d{6}\|$' } 20
        Wait-Until 'the offer to be over' { -not (Test-Offering) } 10
        Assert-True (Test-TargetInFront) 'the other program is still the one in front'

        Step 'the offered code typed and copied from the keyboard, and put away'
        # The keys that ask for a login, with V: the code is typed as the button types it.
        Set-TargetFocus 'user'
        [void](Get-AskedAsBrowser $fill)
        Wait-Until 'the code to be offered again' { Test-Offering } 20
        Send-Shortcut @(0x11, 0x12, 0x56)
        Wait-Typed 'the code typed by its keys' { (Get-Typed) -match '^\d{6}\|$' } 20
        Wait-Until 'the offer to be over' { -not (Test-Offering) } 10
        # With C, it is copied, as a secret is, and nothing is typed.
        $copiedBefore = Get-Copied
        Set-TargetFocus 'user'
        [void](Get-AskedAsBrowser $fill)
        Wait-Until 'the code to be offered a third time' { Test-Offering } 20
        Send-Shortcut @(0x11, 0x12, 0x43)
        Wait-Until 'the code to be on the clipboard' { (Get-Copied) -match '^\d{6}$' } 10
        Wait-Until 'the offer to be over' { -not (Test-Offering) } 10
        Start-Sleep -Seconds 1
        Assert-Equal (Get-Typed) '|' 'What was typed when the code was copied, which is nothing'
        if ($copiedBefore) { Set-Copied $copiedBefore } else { Set-Copied ' ' }
        # A page that has a field for the code is given the code, and nothing is offered.
        $withCode = $fill.Clone()
        $withCode.fields = @($fill.fields) + @(@{ field = 2; kind = 'text'; autocomplete = 'one-time-code'; shown = $true; editable = $true })
        $filled = Get-AskedAsBrowser $withCode
        Assert-Equal @($filled.fills).Count 3 'How many fields a page with one for the code is given something for'
        Start-Sleep -Seconds 2
        Assert-True (-not (Test-Offering)) 'a code that went into the page is not offered'
        # And the button that closes the window puts the code away with nothing done.
        [void](Get-AskedAsBrowser $fill)
        Wait-Until 'the code to be offered once more' { Test-Offering } 20
        Invoke-Clicked (Need 'CodePanelClose')
        Wait-Until 'the offer to be put away' { -not (Test-Offering) } 10
        Assert-Equal (Get-Typed) '|' 'What was typed when the code was put away, which is nothing'
        & $nw settings set browser false | Out-Null
        # The window that what follows is tried in, as it was before this.
        Start-Target 'NW Typing Test'

        Step 'choosing another shortcut, by pressing it'
        Show-Setting
        Send-CameBack
        Wait-Until 'the app in front' { Test-InFront } 10
        Show-Control 'SettingAutotypeShortcut'
        (Need 'SettingAutotypeShortcut').SetFocus()
        Invoke-Pressed 'SettingAutotypeShortcut'
        Wait-Until 'the button waiting for keys' { (Get-Said 'SettingAutotypeShortcut') -eq 'Press the new shortcut' } 10
        # Ctrl, Shift and K.
        Send-Shortcut @(0x11, 0x10, 0x4B)
        Wait-Until 'the new shortcut on the button' { (Get-Said 'SettingAutotypeShortcut') -like '*Ctrl+Shift+K*' } 10
        Wait-Until 'the change written down' { (Get-WrittenSettings).autotype_shortcut -eq 'ctrl+shift+k' } 10
        Assert-True (-not (Find 'SettingAutotypeTaken')) 'Windows gave the app the new shortcut'
        # A key by itself is no shortcut, and changes nothing.
        (Need 'SettingAutotypeShortcut').SetFocus()
        Invoke-Pressed 'SettingAutotypeShortcut'
        Wait-Until 'the button waiting for keys' { (Get-Said 'SettingAutotypeShortcut') -eq 'Press the new shortcut' } 10
        Send-Shortcut @(0x51)
        Wait-Until 'the shortcut as it was' { (Get-Said 'SettingAutotypeShortcut') -like '*Ctrl+Shift+K*' } 10
        Assert-Equal (Get-WrittenSettings).autotype_shortcut 'ctrl+shift+k' 'The shortcut that is written down'
        Set-TargetFocus 'user'
        Send-Shortcut
        Start-Sleep -Seconds 3
        Assert-True (-not (Test-Listing)) 'the shortcut that was is no longer listened for'
        Send-Shortcut @(0x11, 0x10, 0x4B)
        Wait-Until 'the list, at the new shortcut' { Test-Listing } 20
        # The places are typed by the new shortcut's keys with their digits.
        Assert-Equal (Get-Said 'TypingFieldKey0') 'Ctrl+Shift+1' 'The keys the first thing is typed with now'
        Send-Shortcut @(0x11, 0x10, 0x31)
        Wait-Typed 'the user name typed by the new keys' { (Get-Typed) -eq 'one|' } 20
        Invoke-Pressed 'TypingPanelClose'
        Wait-Until 'the list to go' { -not (Test-Listing) } 10

        Step 'turning it off again, after which the shortcut does nothing'
        Show-Setting
        Invoke-Pressed $setting
        Wait-Until 'the switch, turned off' { -not (Test-Ticked $setting) } 10
        Set-TargetFocus 'user'
        Send-Shortcut @(0x11, 0x10, 0x4B)
        Start-Sleep -Seconds 3
        Assert-True (-not (Test-Asking) -and -not (Test-Listing)) 'nothing is shown'
        Assert-Equal (Get-Typed) '|' 'What was typed once the setting is off again'
        Stop-Target
    } $null
} finally {
    Stop-Target
    Stop-Notepad
    Remove-Item -LiteralPath $typedFile, $targetFile -Force -ErrorAction SilentlyContinue
}
Write-Host 'A login is typed into another program''s window one thing at a time: listed beside the window without taking its keyboard, typed where the cursor is, after asking which login where there is a choice, with the master password where the login asks for it, after unlocking where the vault was locked, and at the shortcut that is chosen.'
