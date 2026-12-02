# What the tests of the app share: starting the app that was built, on a profile of its own,
# and finding and using its controls the way a screen reader does, through UI Automation.
#
# The tests need a desktop to show a window on, which the session of whoever is logged in
# has, and so has a GitHub runner. Nothing is typed or clicked with the real keyboard and
# mouse, so the machine can be used meanwhile.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class NwWindow {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr hwnd, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr hwnd, int x, int y, int width, int height, bool repaint);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hwnd, uint message, IntPtr wparam, IntPtr lparam);
  [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hwnd, int how);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int which);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
  [DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr hwnd);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr hwnd, System.Text.StringBuilder name, int size);
  [DllImport("user32.dll", EntryPoint = "SendMessageW")] public static extern IntPtr SendMessage(IntPtr hwnd, uint message, IntPtr wparam, IntPtr lparam);
  [DllImport("user32.dll", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageText(IntPtr hwnd, uint message, IntPtr wparam, System.Text.StringBuilder text);
  [DllImport("shell32.dll", CharSet = CharSet.Unicode)] public static extern uint ExtractIconEx(string file, int index, IntPtr large, IntPtr small, uint count);
}
"@
[NwWindow]::SetProcessDPIAware() | Out-Null

$script:Element = [Windows.Automation.AutomationElement]
$script:Tree = [Windows.Automation.TreeScope]

# Puts the pointer where it is over nothing of the app's: near the far corner of the screen.
# A pointer that rests on the window raises tips there and takes part in what a list that is
# open does, and the window is read and used here by other means. The pointer is only ever
# on the window because a test clicked something for real: see `Start-OtherProgramInFront`.
function Move-PointerAway {
    $width = [NwWindow]::GetSystemMetrics(0)
    $height = [NwWindow]::GetSystemMetrics(1)
    [NwWindow]::SetCursorPos($width - 24, $height - 140) | Out-Null
}

# Starts the app for a platform and configuration, on a new profile that `Stop-App` removes.
#
# `Settings` is what is written into the profile's `settings.json` before the app starts,
# by hand, which is to say without the signature of an open vault. The app takes one thing
# from such a file on trust, while nobody is logged in: whether it keeps an icon in the
# notification area, and so whether closing its window ends it. A test of the app with
# nobody logged in says so here. A test that logs in writes nothing, with `$null`: a file
# that was not written with the vault open is found out at the login, the settings are
# reset, and the app says so, which is a test of its own. What such a test wants set, it
# sets in the app with the vault open, as its user does.
#
# `Arguments` is what the app is started with, as Windows starts it with a word of its own
# when its user signs in. `WithoutWindow` is for a start that is to show none: nothing is
# waited for, and `Wait-Window` finds the window when something has brought it.
function Start-App([string]$Platform, [string]$Configuration = 'Release', [hashtable]$Settings = @{ status_icon = $false }, [string[]]$Arguments = @(), [switch]$WithoutWindow) {
    # The app as it was built here, unless NW_TEST_APP names another copy to try: one an
    # installer set up, by its path, or one that is a package, by the name Windows starts
    # it by. What is tried is then the app as it is handed out.
    if ($env:NW_TEST_APP) {
        $app = $env:NW_TEST_APP
        if (-not (Get-Command $app -ErrorAction SilentlyContinue)) { throw "There is no program at $app to try." }
    } else {
        $app = Join-Path $PSScriptRoot "..\$Platform\$Configuration\NativeWarden\NativeWarden.exe"
        if (-not (Test-Path $app)) { throw "The app is not at $app. Build it first." }
    }
    $script:AppPath = $app
    # A profile of its own for each start, in the folder for what does not last, unless
    # NW_TEST_PROFILES names another: what a package writes under the user's own folder
    # for programs' data, where that one is, Windows keeps apart where a test cannot see it.
    $profiles = if ($env:NW_TEST_PROFILES) { $env:NW_TEST_PROFILES } else { [IO.Path]::GetTempPath() }
    $script:Profile = Join-Path $profiles ("nw-test-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Force $script:Profile | Out-Null
    if ($null -ne $Settings) {
        [IO.File]::WriteAllText((Join-Path $script:Profile 'settings.json'), ($Settings | ConvertTo-Json))
    }
    $env:NW_DATA_DIR = $script:Profile
    Move-PointerAway
    if ($Arguments.Count -gt 0) {
        $script:App = Start-Process -FilePath $app -ArgumentList $Arguments -PassThru
    } else {
        $script:App = Start-Process -FilePath $app -PassThru
    }
    if (-not $WithoutWindow) { Wait-Window }
}

# Waits for the app's window to be on the screen, and has the helpers look in it.
function Wait-Window {
    $deadline = (Get-Date).AddSeconds(60)
    while ($script:App.MainWindowHandle -eq 0) {
        if ($script:App.HasExited) { throw "The app ended as it started, with exit code $($script:App.ExitCode)." }
        if ((Get-Date) -gt $deadline) { throw 'The app showed no window within a minute.' }
        Start-Sleep -Milliseconds 200
        $script:App.Refresh()
    }
    # The same size every time, so that the pictures of one run can be held against another's.
    [NwWindow]::MoveWindow($script:App.MainWindowHandle, 60, 40, 1100, 760, $true) | Out-Null
    $script:Window = $script:Element::FromHandle($script:App.MainWindowHandle)
}

# Ends the app as a user ends it, and says whether it ended by itself and how. Its window
# is closed. An app that keeps an icon in the notification area stays when its window is
# closed, as it does unless it was set not to, and is then told to end, the way its user
# tells it from another start of it.
function Stop-App {
    $ended = $null
    if ($script:App -and -not $script:App.HasExited) {
        $script:App.CloseMainWindow() | Out-Null
        if (-not $script:App.WaitForExit(4000)) {
            Start-Process -FilePath $script:AppPath -ArgumentList '--quit' | Out-Null
        }
        if ($script:App.WaitForExit(15000)) { $ended = $script:App.ExitCode } else { Stop-Process -Id $script:App.Id -Force }
    }
    Stop-OtherProgram
    if ($script:Profile) { Remove-Item -LiteralPath $script:Profile -Recurse -Force -ErrorAction SilentlyContinue }
    $ended
}

# A control, by the name it has in the XAML. Nothing if there is none. It is looked for in
# the app's window, and then in what the app shows in a window of its own, as it does a menu.
function Find([string]$Id, $In = $null) {
    $named = New-Object Windows.Automation.PropertyCondition ($script:Element::AutomationIdProperty), $Id
    if ($In) { return $In.FindFirst($script:Tree::Descendants, $named) }
    $found = $script:Window.FindFirst($script:Tree::Descendants, $named)
    if ($found) { return $found }
    $ours = New-Object Windows.Automation.PropertyCondition ($script:Element::ProcessIdProperty), $script:App.Id
    foreach ($window in $script:Element::RootElement.FindAll($script:Tree::Children, $ours)) {
        $found = $window.FindFirst($script:Tree::Descendants, $named)
        if ($found) { return $found }
    }
}

function Need([string]$Id) {
    $control = Find $Id
    if (-not $control) { throw "There is no '$Id' on the screen." }
    $control
}

# Whether a control is there to be seen.
function Test-Shown([string]$Id) {
    $control = Find $Id
    [bool]($control -and -not $control.Current.IsOffscreen)
}

# What a control says, or what is typed into it.
function Get-Said([string]$Id) {
    $control = Find $Id
    if (-not $control) { return $null }
    $value = $null
    if ($control.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern, [ref]$value)) { return $value.Current.Value }
    $control.Current.Name
}

# What a bar that reports something says: its title and what follows it. Every such bar has
# parts of the same names, so they are looked for inside the one that is meant.
function Get-Reported([string]$Bar) {
    $control = Find $Bar
    if (-not $control -or $control.Current.IsOffscreen) { return $null }
    $parts = foreach ($part in 'Title', 'Message') {
        $found = Find $part $control
        if ($found -and $found.Current.Name) { $found.Current.Name }
    }
    $parts -join ' / '
}

# Whether a box is ticked.
function Test-Ticked([string]$Id) {
    $state = (Need $Id).GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Current.ToggleState
    $state -eq [Windows.Automation.ToggleState]::On
}

function Set-Typed([string]$Id, [string]$Text) {
    (Need $Id).GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($Text)
}

# The rows of a list, as a screen reader finds them. `Like` narrows them to those named so
# in the XAML: a list that has another list inside it is asked for its own rows that way.
function Get-Rows([string]$List, [string]$Like = '*') {
    $rows = New-Object Windows.Automation.PropertyCondition ($script:Element::ControlTypeProperty), ([Windows.Automation.ControlType]::ListItem)
    @((Need $List).FindAll($script:Tree::Descendants, $rows) | Where-Object { $_.Current.AutomationId -like $Like })
}

# What the rows of a list are called, in the order they are in.
function Get-Listed([string]$List, [string]$Like = '*') {
    @(Get-Rows $List $Like | ForEach-Object { $_.Current.Name })
}

# Chooses the row of a list that is called something, as a click on it does. A list draws
# its rows as it has room for them, and reuses what it drew: a row that was found a moment
# ago may stand for another item by the time it is told to do something, when the list has
# just come back onto the screen. So the row is found, chosen, and looked at again.
function Select-Listed([string]$List, [string]$Name, [string]$Like = '*') {
    $chosen = [Windows.Automation.SelectionItemPattern]::Pattern
    foreach ($try in 1..10) {
        $row = Get-Rows $List $Like | Where-Object { $_.Current.Name -eq $Name } | Select-Object -First 1
        if (-not $row) { throw "There is no '$Name' in '$List', which has: $((Get-Listed $List $Like) -join ', ')." }
        try { $row.GetCurrentPattern($chosen).Select() } catch { Start-Sleep -Milliseconds 200; continue }
        Start-Sleep -Milliseconds 200
        $again = Get-Rows $List $Like | Where-Object { $_.Current.Name -eq $Name } | Select-Object -First 1
        if ($again -and $again.GetCurrentPattern($chosen).Current.IsSelected) { return }
    }
    throw "'$Name' in '$List' could not be chosen."
}

# Whether a row of a list is the one that is chosen.
function Test-Selected([string]$List, [string]$Name, [string]$Like = '*') {
    $row = Get-Rows $List $Like | Where-Object { $_.Current.Name -eq $Name } | Select-Object -First 1
    [bool]($row -and $row.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Current.IsSelected)
}

# A control of a kind, by what it is called, which is what a screen reader reads for it:
# the heading over a box to type in, for one. Nothing if there is none.
function Find-Called([string]$Name, [Windows.Automation.ControlType]$Kind) {
    $called = New-Object Windows.Automation.AndCondition `
        (New-Object Windows.Automation.PropertyCondition ($script:Element::NameProperty), $Name),
        (New-Object Windows.Automation.PropertyCondition ($script:Element::ControlTypeProperty), $Kind)
    $found = $script:Window.FindFirst($script:Tree::Descendants, $called)
    if ($found) { return $found }
    $ours = New-Object Windows.Automation.PropertyCondition ($script:Element::ProcessIdProperty), $script:App.Id
    foreach ($window in $script:Element::RootElement.FindAll($script:Tree::Children, $ours)) {
        $found = $window.FindFirst($script:Tree::Descendants, $called)
        if ($found) { return $found }
    }
}

# Types into the box that is called something.
function Set-TypedCalled([string]$Name, [string]$Text) {
    $box = Find-Called $Name ([Windows.Automation.ControlType]::Edit)
    if (-not $box) { throw "There is no box called '$Name' on the screen." }
    $box.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($Text)
}

# Chooses one of the things a box of choices offers, by what the choice is called: opens
# the box, takes the choice, as a click on it does.
function Select-Chosen($Box, [string]$Choice) {
    # The list of a box opens when the box is told to, most of the time. A box that has
    # just been drawn, or drawn again, may not be the one that was found, and a list may
    # close as it opens. So it is looked for anew and told again until the choice is there.
    $named = if ($Box -is [string]) { $Box } else { $null }
    $deadline = (Get-Date).AddSeconds(15)
    $state = 'never found'
    while ($true) {
        $offered = $null
        try {
            if ($named) { $Box = Need $named }
            $opens = $Box.GetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern)
            $state = $opens.Current.ExpandCollapseState
            if ($state -ne [Windows.Automation.ExpandCollapseState]::Expanded) { $opens.Expand() }
            foreach ($wait in 1..6) {
                $offered = Find-Called $Choice ([Windows.Automation.ControlType]::ListItem)
                if ($offered) { break }
                Start-Sleep -Milliseconds 150
            }
            if ($offered) {
                $offered.GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
                try { $opens.Collapse() } catch {}
                return
            }
        } catch {
            $state = "not to be had: $($_.Exception.Message)"
        }
        if ((Get-Date) -gt $deadline) { throw "The box of choices does not offer '$Choice'. The box was $state." }
        Start-Sleep -Milliseconds 200
    }
}
function Get-Chosen([string]$Id) {
    $chosen = (Need $Id).GetCurrentPattern([Windows.Automation.SelectionPattern]::Pattern).Current.GetSelection()
    if ($chosen.Count -gt 0) { $chosen[0].Current.Name }
}

# Chooses a control that is one of several, as a click on it does.
function Select-Control([string]$Id) {
    (Need $Id).GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
}

# The settings the app's profile has written down, as the app left them.
function Get-WrittenSettings {
    Get-Content -LiteralPath (Join-Path $script:Profile 'settings.json') -Raw | ConvertFrom-Json
}

# Whether a control can be used just now.
# Has a control that is further down a page than the window shows come into view, by
# scrolling what it is in: to the middle of where the control can be seen from.
function Show-Control([string]$Id) {
    if (Test-Shown $Id) { return }
    $walker = [Windows.Automation.TreeWalker]::RawViewWalker
    $around = $walker.GetParent((Need $Id))
    $scroll = $null
    while ($around -and -not $around.TryGetCurrentPattern([Windows.Automation.ScrollPattern]::Pattern, [ref]$scroll)) {
        $around = $walker.GetParent($around)
    }
    if (-not $scroll) { throw "'$Id' is out of view, and nothing around it scrolls." }
    $seenFrom = @()
    foreach ($percent in 0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100) {
        $scroll.SetScrollPercent([Windows.Automation.ScrollPattern]::NoScroll, $percent)
        Start-Sleep -Milliseconds 150
        if (Test-Shown $Id) { $seenFrom += $percent }
    }
    if ($seenFrom.Count -eq 0) { throw "'$Id' does not come into view however far what it is in is scrolled." }
    $scroll.SetScrollPercent([Windows.Automation.ScrollPattern]::NoScroll, $seenFrom[[int][Math]::Floor($seenFrom.Count / 2)])
    Wait-Until "'$Id' in view" { Test-Shown $Id } 10
}
function Test-Enabled([string]$Id) {
    $control = Find $Id
    [bool]($control -and $control.Current.IsEnabled)
}

# What is on the clipboard, as text, or nothing. The clipboard is one program's at a time,
# so it is asked again when another has it.
function Get-Copied {
    for ($tried = 0; $tried -lt 40; $tried++) {
        try { return (Get-Clipboard -Raw) } catch { Start-Sleep -Milliseconds 50 }
    }
    throw 'The clipboard could not be read.'
}

# Puts text on the clipboard, as some other program would.
function Set-Copied([string]$Text) {
    for ($tried = 0; $tried -lt 40; $tried++) {
        try { Set-Clipboard $Text; return } catch { Start-Sleep -Milliseconds 50 }
    }
    throw 'The clipboard could not be written.'
}

# Answers the system's dialog for choosing a file, which the app has just put up: types the
# path into it and presses its button. The dialog is a window of the app's own.
function Set-FileChosen([string]$Path) {
    $ours = New-Object Windows.Automation.PropertyCondition ($script:Element::ProcessIdProperty), $script:App.Id
    $isDialog = New-Object Windows.Automation.PropertyCondition ($script:Element::ClassNameProperty), '#32770'
    $dialog = $null
    $deadline = (Get-Date).AddSeconds(20)
    while (-not $dialog) {
        # Where a dialog is in the tree depends on who made it: beside the window, or in it.
        foreach ($window in $script:Element::RootElement.FindAll($script:Tree::Children, $ours)) {
            if ($window.Current.ClassName -eq '#32770') { $dialog = $window; break }
            $inside = $window.FindFirst($script:Tree::Descendants, $isDialog)
            if ($inside) { $dialog = $inside; break }
        }
        if ($dialog) { break }
        if ((Get-Date) -gt $deadline) { throw 'No dialog for choosing a file came up.' }
        Start-Sleep -Milliseconds 150
    }
    # The dialog is made of the system's older controls, which say little of themselves to
    # a screen reader's interface from here. They are found by what they are, and told what
    # to do the way the system tells them. The box for the file's name is the edit box of a
    # combo box that can be seen: the dialog has others, for the address and the search,
    # that are hidden or are not of that kind. The button that says yes is the dialog's first.
    $windows = {
        param([string]$Class)
        foreach ($part in $dialog.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
            if ($part.Current.ClassName -eq $Class -and $part.Current.NativeWindowHandle -ne 0) {
                [pscustomobject]@{ Handle = [IntPtr]$part.Current.NativeWindowHandle; Id = $part.Current.AutomationId }
            }
        }
    }
    # What the dialog is made of, for saying so when it is not what was expected.
    $described = {
        $parts = foreach ($part in $dialog.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
            if ($part.Current.ClassName -in 'Edit', 'Button', 'ComboBox', 'Static') {
                '{0}#{1}"{2}"' -f $part.Current.ClassName, $part.Current.AutomationId, $part.Current.Name
            }
        }
        '"{0}": {1}' -f $dialog.Current.Name, (($parts | Select-Object -First 60) -join ' | ')
    }
    $box = [IntPtr]::Zero
    $deadline = (Get-Date).AddSeconds(10)
    while ($box -eq [IntPtr]::Zero) {
        foreach ($edit in (& $windows 'Edit')) {
            $class = New-Object Text.StringBuilder 64
            [NwWindow]::GetClassName([NwWindow]::GetParent($edit.Handle), $class, 64) | Out-Null
            if ($class.ToString() -eq 'ComboBox' -and [NwWindow]::IsWindowVisible($edit.Handle)) { $box = $edit.Handle; break }
        }
        if ($box -ne [IntPtr]::Zero) { break }
        if ((Get-Date) -gt $deadline) { throw "The dialog for choosing a file has no box for the name. It has: $(& $described)" }
        Start-Sleep -Milliseconds 200
    }
    # What the dialog came up with, kept for a test to hold against what it should have: the
    # name it suggests, and the folder it begins in, which its address bar says after a
    # word and a colon.
    $getText = 0x000D
    $suggested = New-Object Text.StringBuilder 520
    [NwWindow]::SendMessageText($box, $getText, [IntPtr]520, $suggested) | Out-Null
    $address = foreach ($part in $dialog.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
        if ($part.Current.ClassName -eq 'ToolbarWindow32' -and $part.Current.Name -match '^[^:]+: (.+)$') { $Matches[1]; break }
    }
    $script:FileDialog = [pscustomobject]@{ Suggested = $suggested.ToString(); Folder = [string]$address }
    # Typed over what is there, a character at a time: a dialog that suggests a name goes
    # by what was typed into the box, and not by what the box was merely told it holds.
    $selectAll = 0x00B1
    $typed = 0x0102
    $click = 0x00F5
    [NwWindow]::SendMessage($box, $selectAll, [IntPtr]::Zero, [IntPtr](-1)) | Out-Null
    foreach ($character in $Path.ToCharArray()) {
        [NwWindow]::SendMessage($box, $typed, [IntPtr][int]$character, [IntPtr]::Zero) | Out-Null
    }
    $button = (& $windows 'Button' | Where-Object { $_.Id -eq '1' } | Select-Object -First 1).Handle
    if (-not $button) { throw 'The dialog for choosing a file has no button to press.' }
    [NwWindow]::PostMessage($button, $click, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
    # The dialog goes once it has what it asked for. One that stays wanted something else.
    $deadline = (Get-Date).AddSeconds(10)
    while ([NwWindow]::IsWindow($button)) {
        if ((Get-Date) -gt $deadline) {
            throw "The dialog for choosing a file did not go when its button was pressed. It has: $(& $described)"
        }
        Start-Sleep -Milliseconds 150
    }
}

# Tells the app what the system tells a window when the session is locked.
function Send-SessionLocked {
    $changed = 0x02B1
    $locked = 7
    [NwWindow]::PostMessage($script:App.MainWindowHandle, $changed, [IntPtr]$locked, [IntPtr]::Zero) | Out-Null
}

# Takes the app's window off the screen and puts it back in front, as its user does who
# goes to another program and comes back to this one.
function Send-CameBack {
    $handle = [IntPtr]$script:App.MainWindowHandle
    $minimized = 6
    $restored = 9
    [NwWindow]::ShowWindow($handle, $minimized) | Out-Null
    Start-Sleep -Milliseconds 500
    [NwWindow]::ShowWindow($handle, $restored) | Out-Null
    # Windows lets a program put a window in front only while it was the last to be given
    # input, which these tests are not once something has been clicked for real. An input
    # that is nothing, a movement of the mouse by no distance, makes them that.
    [NwWindow]::mouse_event(0, 0, 0, 0, [UIntPtr]::Zero)
    [NwWindow]::SetForegroundWindow($handle) | Out-Null
    Start-Sleep -Milliseconds 500
}

# Whether the app's window is the one in front, which gets what is typed.
function Test-InFront {
    [NwWindow]::GetForegroundWindow() -eq [IntPtr]$script:App.MainWindowHandle
}

# Starts another program and clicks into its window with the mouse, as someone does who is
# working in it. It is then the one in front, and the last to have been given input, which
# is when Windows lets no other program come forward by itself. The program is a window of
# the tests' own making, in a process of its own. This is the one place where the tests use
# the real mouse, and they use it on that window. `Stop-OtherProgram` ends it.
function Start-OtherProgramInFront {
    $shows = 'Add-Type -AssemblyName System.Windows.Forms; ' +
        '$form = New-Object Windows.Forms.Form; $form.Text = ''Another program''; ' +
        '$form.StartPosition = ''Manual''; $form.Left = 420; $form.Top = 160; $form.Width = 760; $form.Height = 420; ' +
        '[Windows.Forms.Application]::Run($form)'
    $script:Other = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile', '-WindowStyle', 'Hidden', '-Command', $shows -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    while ($script:Other.MainWindowHandle -eq 0) {
        if ($script:Other.HasExited) { throw 'The other program ended as it started.' }
        if ((Get-Date) -gt $deadline) { throw 'The other program showed no window.' }
        Start-Sleep -Milliseconds 200
        $script:Other.Refresh()
    }
    $handle = [IntPtr]$script:Other.MainWindowHandle
    $leftDown = 0x0002
    $leftUp = 0x0004
    $deadline = (Get-Date).AddSeconds(10)
    do {
        Start-Sleep -Milliseconds 300
        # A window that has just been made comes up behind the one that is in front. It is
        # put on top first, as `Send-CameBack` puts the app's, and then clicked into.
        [NwWindow]::mouse_event(0, 0, 0, 0, [UIntPtr]::Zero)
        [NwWindow]::SetForegroundWindow($handle) | Out-Null
        Start-Sleep -Milliseconds 200
        $rect = New-Object NwWindow+RECT
        [NwWindow]::GetWindowRect($handle, [ref]$rect) | Out-Null
        [NwWindow]::SetCursorPos([int](($rect.Left + $rect.Right) / 2), [int](($rect.Top + $rect.Bottom) / 2)) | Out-Null
        [NwWindow]::mouse_event($leftDown, 0, 0, 0, [UIntPtr]::Zero)
        [NwWindow]::mouse_event($leftUp, 0, 0, 0, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 300
        if ((Get-Date) -gt $deadline) { throw 'The other program could not be put in front.' }
    } while ([NwWindow]::GetForegroundWindow() -ne $handle)
}

function Stop-OtherProgram {
    if ($script:Other -and -not $script:Other.HasExited) { Stop-Process -Id $script:Other.Id -Force -ErrorAction SilentlyContinue }
    if ($script:Other) { Move-PointerAway }
    $script:Other = $null
}

# Types into the box that searches, which is a box inside the control of that name.
function Set-Searched([string]$Text) {
    $box = Find 'TextBox' (Need 'Search')
    if (-not $box) { throw 'The search has no box to type in.' }
    $box.GetCurrentPattern([Windows.Automation.ValuePattern]::Pattern).SetValue($Text)
}

# Presses one of the commands that are kept under the bar's button for more: opens what is
# under the button, and presses the command once it is there.
function Invoke-More([string]$Id) {
    Invoke-Pressed 'MoreButton'
    $deadline = (Get-Date).AddSeconds(10)
    while (-not (Find $Id)) {
        if ((Get-Date) -gt $deadline) { throw "There is no '$Id' under the button for more." }
        Start-Sleep -Milliseconds 150
    }
    Invoke-Pressed $Id
}

# The first control whose name in the XAML is like a pattern. Nothing if there is none.
function Find-Like([string]$Pattern) {
    # The window is walked while it changes: a part that goes away under the walk ends it
    # with an error, which is nothing found this time. Whoever waits for the part looks again.
    try {
        foreach ($part in $script:Window.FindAll($script:Tree::Descendants, [Windows.Automation.Condition]::TrueCondition)) {
            if ($part.Current.AutomationId -like $Pattern) { return $part }
        }
    } catch {}
}

# Presses a control, given by its name in the XAML or as it was found.
function Invoke-Pressed($Id) {
    $control = if ($Id -is [string]) { Need $Id } else { $Id }
    if (-not $control) { throw 'There is nothing to press.' }
    if (-not $control.Current.IsEnabled) { throw "'$Id' cannot be pressed just now." }
    $pattern = $null
    if ($control.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) { $pattern.Invoke() }
    elseif ($control.TryGetCurrentPattern([Windows.Automation.TogglePattern]::Pattern, [ref]$pattern)) { $pattern.Toggle() }
    else { throw "'$Id' is not something to press." }
}

# Waits until something is so, which is how everything the core does arrives.
function Wait-Until([string]$What, [scriptblock]$Is, [int]$Seconds = 30) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while (-not (& $Is)) {
        if ($script:App.HasExited) { throw "The app ended while waiting for $What." }
        if ((Get-Date) -gt $deadline) { throw "Waited $Seconds seconds for $What, which never came." }
        Start-Sleep -Milliseconds 150
    }
}

function Assert-Equal($Actual, $Expected, [string]$What) {
    if ($Actual -ne $Expected) { throw "$What is '$Actual', and was to be '$Expected'." }
}

function Assert-True($Condition, [string]$What) {
    if (-not $Condition) { throw "Not so: $What." }
}

# Saves a picture of the window as it is drawn, where NW_RENDER_DIR says to keep pictures.
function Save-Picture([string]$Name, [IntPtr]$Of = [IntPtr]::Zero) {
    if (-not $env:NW_RENDER_DIR) { return }
    Start-Sleep -Milliseconds 700
    New-Item -ItemType Directory -Force $env:NW_RENDER_DIR | Out-Null
    # The app's main window, unless another window of its is the one to picture.
    $pictured = if ($Of -ne [IntPtr]::Zero) { $Of } else { [IntPtr]$script:App.MainWindowHandle }
    $rect = New-Object NwWindow+RECT
    [NwWindow]::GetWindowRect($pictured, [ref]$rect) | Out-Null
    $bitmap = New-Object Drawing.Bitmap ($rect.Right - $rect.Left), ($rect.Bottom - $rect.Top)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $surface = $graphics.GetHdc()
    [NwWindow]::PrintWindow($pictured, $surface, 2) | Out-Null
    $graphics.ReleaseHdc($surface)
    $bitmap.Save((Join-Path $env:NW_RENDER_DIR "$Name.png"), [Drawing.Imaging.ImageFormat]::Png)
}

# Runs a test, and ends the script with what it found: the name of the step it failed at,
# in a form a GitHub run shows as an error.
function Invoke-Test([string]$Platform, [string]$Configuration, [scriptblock]$Test, [hashtable]$Settings = @{ status_icon = $false }) {
    $script:Step = 'starting the app'
    $failure = $null
    try {
        Start-App $Platform $Configuration $Settings
        & $Test
        $script:Step = 'closing the app'
        $ended = Stop-App
        Assert-Equal $ended 0 'The exit code of the app when it is closed'
    } catch {
        $failure = "While $($script:Step): $($_.Exception.Message)"
        try { Save-Picture 'failed' } catch {}
    } finally {
        Stop-App | Out-Null
    }
    if ($failure) {
        Write-Host "::error::$failure"
        exit 1
    }
}

function Step([string]$Name) {
    $script:Step = $Name
    Write-Host "- $Name"
}
