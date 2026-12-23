# Tests Windows Hello vault unlock and SSH agent approval: enabling with master password,
# manual unlock button, automatic prompt on starting or returning to the app (and none while
# the vault locks on its own behind another app or in the tray), SSH signing while unlocked,
# locked, or hidden in the tray, and disabling / logging out cleanup.
#
# Runs against a stand-in build where Hello.cpp reads responses from a temp directory
# (NW_TEST_HELLO) instead of invoking real biometric/PIN prompts:
#
#   msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=ARM64 -p:NwStandIns=true
#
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
$aPlace = 'Place*'

# Stand-in directory controlling simulated Windows Hello responses and logging calls.
$hello = Join-Path ([IO.Path]::GetTempPath()) ('nw-hello-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $hello | Out-Null
$env:NW_TEST_HELLO = $hello

# Sets the next simulated Windows Hello answer: proved, declined, failed, or unavailable.
function Set-Hello([string]$Answer) {
    [IO.File]::WriteAllText((Join-Path $hello 'answer.txt'), $Answer)
}
# Sets whether simulated Windows Hello reports as configured on the device.
function Set-HelloSetUp([bool]$IsSetUp) {
    [IO.File]::WriteAllText((Join-Path $hello 'setup.txt'), $(if ($IsSetUp) { 'yes' } else { 'no' }))
}
# Reads logged Windows Hello stand-in calls, optionally filtered by wildcard.
function Get-Asked([string]$Like = '*') {
    $log = Join-Path $hello 'asked.log'
    if (-not (Test-Path $log)) { return @() }
    @(Get-Content $log -Encoding UTF8 | Where-Object { $_ -like $Like })
}
function Lock-Vault {
    Invoke-Pressed 'LockButton'
    Wait-Until 'locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
}
function Unlock-Vault {
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
}
# Returns the AutomationId of the control with the keyboard focus.
function Get-Focused {
    try { [Windows.Automation.AutomationElement]::FocusedElement.Current.AutomationId } catch { $null }
}

Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class NwTray {
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string kind, string title);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint process);
  [DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
}
"@
# Chooses Open in the tray icon's menu, as a person would. Opening the menu activates the app
# while its window is still hidden, so the window then comes to the front of an active app.
function Open-FromTrayMenu {
    $messageOnly = [IntPtr](-3)
    $tray = [IntPtr]::Zero
    do {
        $tray = [NwTray]::FindWindowEx($messageOnly, $tray, 'NativeWarden.Requests', [NullString]::Value)
        [uint32]$process = 0
        [NwTray]::GetWindowThreadProcessId($tray, [ref]$process) | Out-Null
    } while ($tray -ne [IntPtr]::Zero -and $process -ne $script:App.Id)
    if ($tray -eq [IntPtr]::Zero) { throw 'Tray icon window not found.' }
    # The icon's callback message (WM_APP + 1) reporting WM_CONTEXTMENU.
    [NwWindow]::PostMessage($tray, 0x8001, [IntPtr]((300 -shl 16) -bor 300), [IntPtr]0x007B) | Out-Null
    Start-Sleep -Seconds 1
    # Down to Open, then Enter.
    foreach ($key in [byte]0x28, [byte]0x0D) {
        [NwTray]::keybd_event($key, 0, 0, [UIntPtr]::Zero)
        [NwTray]::keybd_event($key, 0, 2, [UIntPtr]::Zero)
        Start-Sleep -Milliseconds 300
    }
}
# Quits the app and starts it again on the same profile, which leaves the vault locked.
function Restart-App([string[]]$Arguments = @()) {
    Start-Process -FilePath $script:AppPath -ArgumentList '--quit' | Out-Null
    Assert-True ($script:App.WaitForExit(20000)) 'running app exits cleanly'
    $with = if ($Arguments.Count -gt 0) { @{ ArgumentList = $Arguments } } else { @{} }
    $script:App = Start-Process -FilePath $script:AppPath -PassThru @with
}
function Show-Settings {
    Open-Settings 'Security'
    Wait-Until 'Security settings' { Test-Shown 'SettingHello' } 10
}
# Toggles Windows Hello on and submits $With in the master password prompt.
function Enable-Hello([string]$With) {
    Invoke-Pressed 'SettingHello'
    Wait-Until 'master password prompt' { Find 'HelloPassword' } 10
    Set-Typed 'HelloPassword' $With
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'master password prompt closed' { -not (Find 'HelloPassword') } 10
}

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
    Wait-Until 'initial vault items' { (Get-Listed 'Items').Count -eq 3 } 30

    Step 'checking Windows Hello setting starts off'
    Show-Settings
    Wait-Until 'Windows Hello toggle enabled' { Test-Enabled 'SettingHello' } 10
    Assert-True (-not (Test-Ticked 'SettingHello')) 'Windows Hello starts disabled'
    Assert-True (-not (Test-Shown 'SettingHelloOpen')) 'Windows Sign-in options link is hidden when Hello is available'

    Step 'testing failed/canceled Windows Hello enable attempts'
    Invoke-Pressed 'SettingHello'
    Wait-Until 'master password prompt' { Find 'HelloPassword' } 10
    Assert-True (-not (Test-Ticked 'SettingHello')) 'toggle stays off while prompt is open'
    Save-Picture 'settings-hello-password'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'master password prompt closed' { -not (Find 'HelloPassword') } 10
    Assert-Equal (Get-Asked).Count 0 'Hello calls after canceling password prompt'
    # Wrong master password must delete the newly created Hello key.
    Set-Hello 'proved'
    Enable-Hello 'not the master password'
    Wait-Until 'wrong password error' { (Get-Reported 'SettingHelloProblem') -like '*Incorrect master password*' } 60
    Assert-True (-not (Test-Ticked 'SettingHello')) 'wrong master password leaves Hello off'
    Assert-Equal ((Get-Asked) -join ', ') 'make, forget' 'Hello stand-in calls'
    Save-Picture 'settings-hello-refused'
    # Declining Windows Hello should stay silent and leave Hello off.
    Set-Hello 'declined'
    Enable-Hello $password
    Wait-Until 'second Hello make call' { (Get-Asked 'make').Count -eq 2 } 10
    Wait-Until 'Windows Hello toggle re-enabled' { Test-Enabled 'SettingHello' } 10
    Assert-True (-not (Test-Ticked 'SettingHello')) 'declining Hello leaves it off'
    Assert-True (-not (Get-Reported 'SettingHelloProblem')) 'previous error cleared after cancel'

    Step 'enabling Windows Hello'
    Set-Hello 'proved'
    Enable-Hello $password
    Wait-Until 'Windows Hello enabled' { Test-Ticked 'SettingHello' } 60
    Assert-True (-not (Get-Reported 'SettingHelloProblem')) 'no error shown'
    Assert-Equal (Get-Asked 'use').Count 0 'Hello unlock calls before locking'
    Save-Picture 'settings-hello'

    Step 'locking vault does not immediately prompt Windows Hello'
    Lock-Vault
    Assert-True (Test-Shown 'UseDevice') 'Unlock with Windows Hello button is visible'
    Assert-Equal (Get-Said 'UseDevice') 'Unlock with Windows Hello' 'Windows Hello button label'
    Start-Sleep -Seconds 2
    Assert-Equal (Get-Asked 'use').Count 0 'Hello unlock calls right after manual lock'
    Save-Picture 'unlock-hello'

    Step 'testing manual Windows Hello unlock (declined, failed, succeeded)'
    Set-Hello 'declined'
    Invoke-Pressed 'UseDevice'
    Wait-Until 'Hello use call' { (Get-Asked 'use').Count -eq 1 } 10
    Wait-Until 'Windows Hello button re-enabled' { Test-Enabled 'UseDevice' } 10
    Assert-True (-not (Get-Reported 'DeviceProblem')) 'canceling Hello shows no error'
    Assert-Equal (Get-Said 'Submit') 'Unlock' 'Vault remains locked'
    Set-Hello 'failed'
    Invoke-Pressed 'UseDevice'
    Wait-Until 'Windows Hello failure banner' { (Get-Reported 'DeviceProblem') -like '*Windows Hello*couldn*t be used*' } 10
    Save-Picture 'unlock-hello-failed'
    Set-Hello 'proved'
    Wait-Until 'Windows Hello button re-enabled' { Test-Enabled 'UseDevice' } 10
    Invoke-Pressed 'UseDevice'
    Wait-Until 'unlocked vault' { Find 'Items' } 30
    Assert-Equal (Get-Asked 'use').Count 3 'Hello unlock calls after three button presses'

    Step 'returning to locked app auto-prompts Windows Hello once'
    Lock-Vault
    Set-Hello 'declined'
    Send-CameBack
    Wait-Until 'auto-prompted Hello call' { (Get-Asked 'use').Count -eq 4 } 15
    Wait-Until 'Windows Hello button re-enabled' { Test-Enabled 'UseDevice' } 10
    Send-CameBack
    Start-Sleep -Seconds 2
    Assert-Equal (Get-Asked 'use').Count 4 'Hello does not re-prompt after user declined'
    Assert-True (-not (Get-Reported 'DeviceProblem')) 'auto-prompt decline shows no error'
    # Unlocking via password and re-locking resets the auto-prompt guard.
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Lock-Vault
    Set-Hello 'proved'
    Send-CameBack
    Wait-Until 'vault unlocked on return' { Find 'Items' } 30
    Assert-Equal (Get-Asked 'use').Count 5 'Total Hello unlock calls'

    Step 'vault locking on its own behind another app waits for the user to return'
    # The lock screen appears while another app is in front: it must neither activate the
    # window nor ask for Windows Hello until the user comes back.
    Set-Hello 'declined'
    Start-OtherProgramInFront
    Send-SessionLocked
    Wait-Until 'locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Start-Sleep -Seconds 2
    Assert-Equal (Get-Asked 'use').Count 5 'Hello unlock calls after locking behind another app'
    Assert-True (-not (Test-InFront)) 'locking left the other app in front'
    Stop-OtherProgram
    Send-CameBack
    Wait-Until 'auto-prompted Hello call on return' { (Get-Asked 'use').Count -eq 6 } 15
    Wait-Until 'password box focused on return' { (Get-Focused) -eq 'Password' } 10
    Start-Sleep -Seconds 1
    Assert-Equal (Get-Asked 'use').Count 6 'Hello prompts once on return'

    Step 'vault locking on its own in the tray waits for the window to open'
    Unlock-Vault
    $shown = [IntPtr]$script:App.MainWindowHandle
    $script:App.CloseMainWindow() | Out-Null
    Wait-Until 'window hidden to tray' { -not [NwWindow]::IsWindowVisible($shown) } 10
    Send-SessionLocked
    Start-Sleep -Seconds 3
    Assert-Equal (Get-Asked 'use').Count 6 'Hello unlock calls after locking in the tray'
    Assert-True (-not [NwWindow]::IsWindowVisible($shown)) 'window stayed in the tray'
    Open-FromTrayMenu
    Wait-Until 'window opened from the tray menu' { [NwWindow]::IsWindowVisible($shown) } 10
    Wait-Until 'auto-prompted Hello call on opening' { (Get-Asked 'use').Count -eq 7 } 15
    Wait-Until 'password box focused on opening' { (Get-Focused) -eq 'Password' } 10
    Assert-Equal (Get-Said 'Submit') 'Unlock' 'Vault remains locked after declining'
    Unlock-Vault

    Step 'starting the app on a locked vault auto-prompts Windows Hello once'
    Restart-App
    Wait-Until 'auto-prompted Hello call on starting' { (Get-Asked 'use').Count -eq 8 } 30
    Wait-Window
    Start-Sleep -Seconds 1
    Assert-Equal (Get-Asked 'use').Count 8 'Hello prompts once on starting'

    Step 'starting at sign-in waits for the window to open'
    Restart-App '--at-sign-in'
    Start-Sleep -Seconds 6
    $script:App.Refresh()
    Assert-True ($script:App.MainWindowHandle -eq 0) 'window stayed in the tray'
    Assert-Equal (Get-Asked 'use').Count 8 'Hello unlock calls after starting at sign-in'
    # Over another app, Windows activates a window that opens for the first time before it is
    # in front, and does not activate it again. Leave the window alone until the prompt came.
    Start-OtherProgramInFront
    Start-Process -FilePath $script:AppPath | Out-Null
    Wait-Until 'auto-prompted Hello call on first opening' { (Get-Asked 'use').Count -eq 9 } 15
    Stop-OtherProgram
    Wait-Window
    Wait-Until 'locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Unlock-Vault

    Step 'creating an SSH key and enabling the SSH agent'
    Invoke-Pressed 'NewButton'
    Wait-Until 'New item menu' { Find 'NewSshKey' } 10
    Invoke-Pressed 'NewSshKey'
    Wait-Until 'SSH key editor' { (Get-Said 'EditorTitle') -eq 'New SSH key' } 15
    Set-Typed 'EditorName' 'Deploy key'
    Wait-Until 'Save button enabled' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'saved SSH key detail' { (Get-Said 'DetailName') -eq 'Deploy key' } 60
    $keyFile = Join-Path ([IO.Path]::GetTempPath()) ('nw-key-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.pub')
    $signed = Join-Path ([IO.Path]::GetTempPath()) ('nw-signed-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    [IO.File]::WriteAllText($keyFile, (Get-Said 'Field0.Value') + "`n")
    [IO.File]::WriteAllText($signed, 'what is signed')
    Open-Settings 'SshAgent'
    Wait-Until 'SSH agent settings' { Find 'Setting4' } 10
    Invoke-Pressed 'Setting4'
    Wait-Until 'SSH agent pipe address' { Find 'SshAddress' } 15
    $env:SSH_AUTH_SOCK = Get-Said 'SshAddress'
    $sign = {
        Remove-Item -LiteralPath "$signed.sig" -Force -ErrorAction SilentlyContinue
        Start-Process -FilePath 'ssh-keygen' -ArgumentList '-Y', 'sign', '-f', $keyFile, '-n', 'file', $signed -PassThru -WindowStyle Hidden
    }

    Step 'SSH signing prompt via Windows Hello without stealing window focus'
    # While another app is active, Windows Hello displays its own system prompt on top
    # without activating the NativeWarden main window.
    Start-OtherProgramInFront
    Set-Hello 'proved'
    $signing = & $sign
    Assert-True ($signing.WaitForExit(30000)) 'ssh-keygen exited'
    Assert-Equal $signing.ExitCode 0 'ssh-keygen exit code when approved via Hello'
    Assert-True (Test-Path "$signed.sig") 'signature file created'
    Assert-Equal (Get-Asked 'agree*').Count 1 'Hello agree calls'
    Assert-True (@(Get-Asked 'agree*')[-1] -like '*Deploy key*sign*file*') "Hello prompt includes key name and purpose: $(@(Get-Asked 'agree*')[-1])"
    Assert-True (-not (Find 'SshAskBody')) 'fallback dialog not shown'
    Assert-True (-not (Test-InFront)) 'main window stayed in background'
    # Declining Windows Hello denies the signing request without falling back to a dialog.
    Set-Hello 'declined'
    $signing = & $sign
    Assert-True ($signing.WaitForExit(30000)) 'ssh-keygen exited'
    Assert-True ($signing.ExitCode -ne 0) 'ssh-keygen denied'
    Assert-True (-not (Test-Path "$signed.sig")) 'no signature created'
    Assert-True (-not (Find 'SshAskBody')) 'no fallback dialog after explicit decline'
    Assert-True (-not (Test-InFront)) 'main window stayed in background'
    # If Windows Hello fails, fall back to the text confirmation dialog and bring window forward.
    Set-Hello 'failed'
    $signing = & $sign
    Wait-Until 'fallback SSH confirmation dialog' { Find 'SshAskBody' } 30
    Wait-Until 'app window brought to front' { Test-InFront } 10
    Stop-OtherProgram
    Invoke-Pressed 'PrimaryButton'
    Assert-True ($signing.WaitForExit(30000)) 'ssh-keygen exited'
    Assert-Equal $signing.ExitCode 0 'ssh-keygen exit code after dialog approval'
    Assert-Equal (Get-Asked 'agree*').Count 3 'Total Hello agree calls'

    Step 'SSH signing while locked unlocks via Hello and approves in one prompt'
    Lock-Vault
    $used = (Get-Asked 'use').Count
    Set-Hello 'proved'
    $signing = & $sign
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Assert-True ($signing.WaitForExit(30000)) 'ssh-keygen exited'
    Assert-Equal $signing.ExitCode 0 'ssh-keygen exit code'
    Assert-Equal (Get-Asked 'use').Count ($used + 1) 'Single Hello unlock call'
    Assert-Equal (Get-Asked 'agree*').Count 3 'No extra Hello agree prompt after unlock'

    Step 'SSH signing restores window from system tray on Hello fallback'
    $shown = [IntPtr]$script:App.MainWindowHandle
    $script:App.CloseMainWindow() | Out-Null
    Wait-Until 'window hidden to tray' { -not [NwWindow]::IsWindowVisible($shown) } 10
    Set-Hello 'failed'
    $signing = & $sign
    Wait-Until 'window restored from tray' { [NwWindow]::IsWindowVisible($shown) } 30
    Wait-Until 'fallback SSH confirmation dialog' { Find 'SshAskBody' } 30
    Invoke-Pressed 'CloseButton'
    Assert-True ($signing.WaitForExit(30000)) 'ssh-keygen exited'
    Assert-True ($signing.ExitCode -ne 0) 'ssh-keygen denied'
    Remove-Item -LiteralPath $keyFile, $signed, "$signed.sig" -Force -ErrorAction SilentlyContinue

    Step 'handling Windows Hello removed from OS while enabled'
    Lock-Vault
    $used = (Get-Asked 'use').Count
    Set-HelloSetUp $false
    Send-CameBack
    Start-Sleep -Seconds 2
    Assert-True (-not (Get-Reported 'DeviceProblem')) 'auto-prompt unavailability stays silent'
    Invoke-Pressed 'UseDevice'
    Wait-Until 'Hello unavailable error' { (Get-Reported 'DeviceProblem') -like '*no longer set up*' } 10
    Assert-Equal (Get-Said 'Submit') 'Unlock' 'Vault remains locked'
    Set-HelloSetUp $true

    Step 'disabling Windows Hello'
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Show-Settings
    Wait-Until 'Windows Hello toggle on' { Test-Ticked 'SettingHello' } 10
    Invoke-Pressed 'SettingHello'
    Wait-Until 'Windows Hello disabled' { -not (Test-Ticked 'SettingHello') } 10
    Assert-Equal @(Get-Asked)[-1] 'forget' 'Last Hello call removed stored key'
    Assert-True (-not (Find 'HelloPassword')) 'disabling Hello requires no password'
    Lock-Vault
    Assert-True (-not (Test-Shown 'UseDevice')) 'Hello unlock button hidden when disabled'
    $used = (Get-Asked 'use').Count
    Send-CameBack
    Start-Sleep -Seconds 2
    Assert-Equal (Get-Asked 'use').Count $used 'No Hello prompt on return when disabled'

    Step 'displaying Sign-in options link when Windows Hello is not configured'
    Set-HelloSetUp $false
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'unlocked vault' { Find 'Items' } 60
    Show-Settings
    Wait-Until 'Windows Sign-in options link' { Test-Shown 'SettingHelloOpen' } 10
    Assert-True (-not (Test-Enabled 'SettingHello')) 'Hello toggle disabled when not configured'
    Assert-True ((Get-Said 'SettingHelloNote') -like '*set up on this PC*') 'note explains Hello is not set up'
    Save-Picture 'settings-hello-missing'

    Step 'logging out deletes stored Windows Hello key'
    Set-HelloSetUp $true
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'vault view' { Test-Shown 'Items' } 10
    Show-Settings
    Wait-Until 'Windows Hello toggle enabled' { Test-Enabled 'SettingHello' } 10
    Set-Hello 'proved'
    Enable-Hello $password
    Wait-Until 'Windows Hello enabled' { Test-Ticked 'SettingHello' } 60
    Assert-Equal @(Get-Asked)[-1] 'make' 'Last Hello call created key'
    Open-Settings 'Account'
    Wait-Until 'Account settings' { Find 'AccountLogOut' } 10
    Invoke-Pressed 'AccountLogOut'
    Wait-Until 'logout confirmation' { Find 'ConfirmBody' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'login form' { Test-Shown 'Email' } 30
    Assert-Equal @(Get-Asked)[-1] 'forget' 'Logging out removed Windows Hello key'
} $null
Remove-Item -LiteralPath $hello -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'Windows Hello tests passed.'
