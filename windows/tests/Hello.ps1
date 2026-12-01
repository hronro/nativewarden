# The tests of unlocking with Windows Hello, and of Windows Hello saying yes to a program
# that wants to use an SSH key: turning it on in the settings, which takes the master
# password; the button on the lock screen; being asked without the button, once, on coming
# back to the app; a request to use a key, with the vault open, locked, and with the app put
# away in the notification area; and turning it off.
#
# Hello wants the PIN, the face or the finger of whoever is signed in to Windows, which a
# test cannot give. So these run against a build of the app made for it,
#
#   msbuild NativeWarden.slnx -p:Configuration=Release -p:Platform=ARM64 -p:NwStandIns=true
#
# in which Hello is stood in for by a folder: what is asked of Hello is written to a file
# there, and answered with the word in another. See Hello.cpp. Everything else is the app as
# it is: when Hello is asked, and what an answer comes to, are the core's to say, and that
# is what is tested here. That Windows' own Hello is asked rightly is tried by hand.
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
$aPlace = 'Place*'

# The folder that stands in for Hello: what it is to answer, and what it was asked.
$hello = Join-Path ([IO.Path]::GetTempPath()) ('nw-hello-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force $hello | Out-Null
$env:NW_TEST_HELLO = $hello

# Has Hello answer the next askings with this: proved, declined, failed or unavailable.
function Set-Hello([string]$Answer) {
    [IO.File]::WriteAllText((Join-Path $hello 'answer.txt'), $Answer)
}
# Says whether Windows has a Hello set up at all.
function Set-HelloSetUp([bool]$IsSetUp) {
    [IO.File]::WriteAllText((Join-Path $hello 'setup.txt'), $(if ($IsSetUp) { 'yes' } else { 'no' }))
}
# What Hello has been asked so far, one asking to a line, or those of them like a pattern.
function Get-Asked([string]$Like = '*') {
    $log = Join-Path $hello 'asked.log'
    if (-not (Test-Path $log)) { return @() }
    @(Get-Content $log -Encoding UTF8 | Where-Object { $_ -like $Like })
}
function Lock-Vault {
    Invoke-Pressed 'AccountButton'
    Wait-Until 'the account''s menu' { Find 'AccountLock' } 10
    Invoke-Pressed 'AccountLock'
    Wait-Until 'the locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
}
function Show-Settings {
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Test-Shown 'SettingHello' } 10
}
# Presses the switch for Hello and gives the master password where it is then asked for.
function Enable-Hello([string]$With) {
    Invoke-Pressed 'SettingHello'
    Wait-Until 'the question for the master password' { Find 'HelloPassword' } 10
    Set-Typed 'HelloPassword' $With
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the question to go' { -not (Find 'HelloPassword') } 10
}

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
    Wait-Until 'the items' { (Get-Listed 'Items').Count -eq 3 } 30

    Step 'finding Windows Hello in the settings, turned off'
    Show-Settings
    Wait-Until 'word from Windows that it has a Hello' { Test-Enabled 'SettingHello' } 10
    Assert-True (-not (Test-Ticked 'SettingHello')) 'the vault is not opened with Hello unless that is turned on'
    Assert-True (-not (Test-Shown 'SettingHelloOpen')) 'nothing points at where Hello is set up, since it is'

    Step 'not turning it on: without the password, with a wrong one, and with Hello called off'
    Invoke-Pressed 'SettingHello'
    Wait-Until 'the question for the master password' { Find 'HelloPassword' } 10
    Assert-True (-not (Test-Ticked 'SettingHello')) 'the switch says what is so, and not what was pressed'
    Save-Picture 'settings-hello-password'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the question to go' { -not (Find 'HelloPassword') } 10
    Assert-Equal (Get-Asked).Count 0 'How often Hello was asked, with no password given'
    # A wrong password: the key that Hello made for it is of no use, and is removed.
    Set-Hello 'proved'
    Enable-Hello 'not the master password'
    Wait-Until 'word that it was not turned on' { (Get-Reported 'SettingHelloProblem') -like '*not the master password*' } 60
    Assert-True (-not (Test-Ticked 'SettingHello')) 'a wrong password turns nothing on'
    Assert-Equal ((Get-Asked) -join ', ') 'make, forget' 'What was asked of Hello'
    Save-Picture 'settings-hello-refused'
    # Hello called off: nothing to remark on, and nothing turned on.
    Set-Hello 'declined'
    Enable-Hello $password
    Wait-Until 'Hello asked' { (Get-Asked 'make').Count -eq 2 } 10
    Wait-Until 'the switch back' { Test-Enabled 'SettingHello' } 10
    Assert-True (-not (Test-Ticked 'SettingHello')) 'calling Hello off turns nothing on'
    Assert-True (-not (Get-Reported 'SettingHelloProblem')) 'and what went wrong before is no longer said'

    Step 'turning it on'
    Set-Hello 'proved'
    Enable-Hello $password
    Wait-Until 'Hello turned on' { Test-Ticked 'SettingHello' } 60
    Assert-True (-not (Get-Reported 'SettingHelloProblem')) 'nothing went wrong'
    Assert-Equal (Get-Asked 'use').Count 0 'How often the vault was opened with Hello so far'
    Save-Picture 'settings-hello'

    Step 'locking the vault, which asks nothing of Hello'
    Lock-Vault
    Assert-True (Test-Shown 'UseDevice') 'the lock screen has a button for Hello'
    Assert-Equal (Get-Said 'UseDevice') 'Unlock with Windows Hello' 'What the button is called'
    Start-Sleep -Seconds 2
    Assert-Equal (Get-Asked 'use').Count 0 'How often whoever locked the vault was asked to open it again'
    Save-Picture 'unlock-hello'

    Step 'asking Hello with the button: called off, failing, and opening the vault'
    Set-Hello 'declined'
    Invoke-Pressed 'UseDevice'
    Wait-Until 'Hello asked' { (Get-Asked 'use').Count -eq 1 } 10
    Wait-Until 'the button back' { Test-Enabled 'UseDevice' } 10
    Assert-True (-not (Get-Reported 'DeviceProblem')) 'calling it off is nothing to remark on'
    Assert-Equal (Get-Said 'Submit') 'Unlock' 'The vault is still locked'
    Set-Hello 'failed'
    Invoke-Pressed 'UseDevice'
    Wait-Until 'word of what went wrong' { (Get-Reported 'DeviceProblem') -like '*did not unlock*could not be used*' } 10
    Save-Picture 'unlock-hello-failed'
    Set-Hello 'proved'
    Wait-Until 'the button back' { Test-Enabled 'UseDevice' } 10
    Invoke-Pressed 'UseDevice'
    Wait-Until 'the open vault' { Find 'Items' } 30
    Assert-Equal (Get-Asked 'use').Count 3 'How often Hello was asked, once for each press'

    Step 'coming back to the app and finding it locked, which asks Hello once'
    Lock-Vault
    Set-Hello 'declined'
    Send-CameBack
    Wait-Until 'Hello asked' { (Get-Asked 'use').Count -eq 4 } 15
    Wait-Until 'the button back' { Test-Enabled 'UseDevice' } 10
    Send-CameBack
    Start-Sleep -Seconds 2
    Assert-Equal (Get-Asked 'use').Count 4 'How often Hello was asked: not again for coming back again'
    Assert-True (-not (Get-Reported 'DeviceProblem')) 'nothing is said to someone who did not ask'
    # Opened with the password and locked again, coming back opens it.
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'Items' } 60
    Lock-Vault
    Set-Hello 'proved'
    Send-CameBack
    Wait-Until 'the vault opened for coming back' { Find 'Items' } 30
    Assert-Equal (Get-Asked 'use').Count 5 'How often Hello was asked'

    Step 'making an SSH key, and turning the SSH agent on'
    Invoke-Pressed 'NewButton'
    Wait-Until 'the kinds there are to make' { Find 'NewSshKey' } 10
    Invoke-Pressed 'NewSshKey'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New SSH key' } 15
    Set-Typed 'EditorName' 'Deploy key'
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'the key' { (Get-Said 'DetailName') -eq 'Deploy key' } 60
    $keyFile = Join-Path ([IO.Path]::GetTempPath()) ('nw-key-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.pub')
    $signed = Join-Path ([IO.Path]::GetTempPath()) ('nw-signed-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    [IO.File]::WriteAllText($keyFile, (Get-Said 'Field0.Value') + "`n")
    [IO.File]::WriteAllText($signed, 'what is signed')
    Show-Settings
    Invoke-Pressed 'Setting4'
    Wait-Until 'where the agent listens' { Find 'SshAddress' } 15
    $env:SSH_AUTH_SOCK = Get-Said 'SshAddress'
    $sign = {
        Remove-Item -LiteralPath "$signed.sig" -Force -ErrorAction SilentlyContinue
        Start-Process -FilePath 'ssh-keygen' -ArgumentList '-Y', 'sign', '-f', $keyFile, '-n', 'file', $signed -PassThru -WindowStyle Hidden
    }

    Step 'a program that wants to sign with a key: Hello is asked, and says what for'
    # Whoever runs the program is working in another one, as in a terminal. Hello's own
    # prompt says what is asked, so the app's window has nothing to show and stays where
    # it is: whoever answered is back with the program that asked.
    Start-OtherProgramInFront
    Set-Hello 'proved'
    $signing = & $sign
    Assert-True ($signing.WaitForExit(30000)) 'the program was answered'
    Assert-Equal $signing.ExitCode 0 'The exit code of a program Hello said yes to'
    Assert-True (Test-Path "$signed.sig") 'the file was signed'
    Assert-Equal (Get-Asked 'agree*').Count 1 'How often Hello was asked to agree'
    Assert-True (@(Get-Asked 'agree*')[-1] -like '*Deploy key*sign*file*') "Hello says which key, and what for: $(@(Get-Asked 'agree*')[-1])"
    Assert-True (-not (Find 'SshAskBody')) 'the question is not put in words as well'
    Assert-True (-not (Test-InFront)) 'the app did not come in front of the other program for it'
    # Calling it off is the no.
    Set-Hello 'declined'
    $signing = & $sign
    Assert-True ($signing.WaitForExit(30000)) 'the program was answered'
    Assert-True ($signing.ExitCode -ne 0) 'and was refused'
    Assert-True (-not (Test-Path "$signed.sig")) 'nothing was signed'
    Assert-True (-not (Find 'SshAskBody')) 'a no is not asked about again in words'
    Assert-True (-not (Test-InFront)) 'nor did the app come forward for a no'
    # Where nothing comes of asking Hello, the question is put in words, which the app's
    # window is needed for: it comes in front of the other program.
    Set-Hello 'failed'
    $signing = & $sign
    Wait-Until 'the question about the key, in words' { Find 'SshAskBody' } 30
    Wait-Until 'the app in front of the other program' { Test-InFront } 10
    Stop-OtherProgram
    Invoke-Pressed 'PrimaryButton'
    Assert-True ($signing.WaitForExit(30000)) 'the program was answered'
    Assert-Equal $signing.ExitCode 0 'The exit code of a program that was allowed the key in words'
    Assert-Equal (Get-Asked 'agree*').Count 3 'How often Hello was asked to agree: once for each request'

    Step 'a program that asks while the vault is locked: Hello opens the vault, which is the yes'
    Lock-Vault
    $used = (Get-Asked 'use').Count
    Set-Hello 'proved'
    $signing = & $sign
    Wait-Until 'the open vault' { Find 'Items' } 60
    Assert-True ($signing.WaitForExit(30000)) 'the program was answered'
    Assert-Equal $signing.ExitCode 0 'The exit code of a program that waited for the vault'
    Assert-Equal (Get-Asked 'use').Count ($used + 1) 'How often Hello was asked: once, for the vault and the key together'
    Assert-Equal (Get-Asked 'agree*').Count 3 'How often Hello was asked to agree: not again'

    Step 'a program that asks while the app is put away in the notification area'
    Show-Settings
    Invoke-Pressed 'Setting12'
    Wait-Until 'the change written down' { (Get-WrittenSettings).status_icon -eq $true } 10
    $shown = [IntPtr]$script:App.MainWindowHandle
    $script:App.CloseMainWindow() | Out-Null
    Wait-Until 'the window put away' { -not [NwWindow]::IsWindowVisible($shown) } 10
    Set-Hello 'failed'
    $signing = & $sign
    Wait-Until 'the window back on the screen' { [NwWindow]::IsWindowVisible($shown) } 30
    Wait-Until 'the question about the key, in words' { Find 'SshAskBody' } 30
    Invoke-Pressed 'CloseButton'
    Assert-True ($signing.WaitForExit(30000)) 'the program was answered'
    Assert-True ($signing.ExitCode -ne 0) 'and was refused'
    Wait-Until 'the settings again' { Test-Enabled 'Setting12' } 10
    Invoke-Pressed 'Setting12'
    Wait-Until 'the change written down' { (Get-WrittenSettings).status_icon -eq $false } 10
    Remove-Item -LiteralPath $keyFile, $signed, "$signed.sig" -Force -ErrorAction SilentlyContinue

    Step 'a Hello that has been taken away from Windows since'
    Lock-Vault
    $used = (Get-Asked 'use').Count
    Set-HelloSetUp $false
    Send-CameBack
    Start-Sleep -Seconds 2
    Assert-True (-not (Get-Reported 'DeviceProblem')) 'nothing is said to someone who did not ask'
    Invoke-Pressed 'UseDevice'
    Wait-Until 'word that Hello is not there' { (Get-Reported 'DeviceProblem') -like '*not set up*' } 10
    Assert-Equal (Get-Said 'Submit') 'Unlock' 'The vault is still locked'
    Set-HelloSetUp $true

    Step 'turning it off'
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'Items' } 60
    Show-Settings
    Wait-Until 'the switch, turned on' { Test-Ticked 'SettingHello' } 10
    Invoke-Pressed 'SettingHello'
    Wait-Until 'Hello turned off' { -not (Test-Ticked 'SettingHello') } 10
    Assert-Equal @(Get-Asked)[-1] 'forget' 'The last thing asked of Hello: to remove its key'
    Assert-True (-not (Find 'HelloPassword')) 'turning it off asks for nothing'
    Lock-Vault
    Assert-True (-not (Test-Shown 'UseDevice')) 'the lock screen has no button for Hello any more'
    $used = (Get-Asked 'use').Count
    Send-CameBack
    Start-Sleep -Seconds 2
    Assert-Equal (Get-Asked 'use').Count $used 'How often Hello was asked on coming back, now that it opens nothing'

    Step 'a Windows that has no Hello set up'
    Set-HelloSetUp $false
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'Items' } 60
    Show-Settings
    Wait-Until 'the way to where Hello is set up' { Test-Shown 'SettingHelloOpen' } 10
    Assert-True (-not (Test-Enabled 'SettingHello')) 'it cannot be turned on'
    Assert-True ((Get-Said 'SettingHelloNote') -like '*not set up*') 'and the settings say why'
    Save-Picture 'settings-hello-missing'

    Step 'logging out with Hello turned on, which leaves no key of Hello''s behind'
    Set-HelloSetUp $true
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'the vault again' { Test-Shown 'Items' } 10
    Show-Settings
    Wait-Until 'word from Windows that it has a Hello' { Test-Enabled 'SettingHello' } 10
    Set-Hello 'proved'
    Enable-Hello $password
    Wait-Until 'Hello turned on' { Test-Ticked 'SettingHello' } 60
    Assert-Equal @(Get-Asked)[-1] 'make' 'The last thing asked of Hello: a key'
    Invoke-Pressed 'AccountButton'
    Wait-Until 'the account''s menu' { Find 'AccountLogOut' } 10
    Invoke-Pressed 'AccountLogOut'
    Wait-Until 'the question' { Find 'ConfirmBody' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the login form' { Test-Shown 'Email' } 30
    Assert-Equal @(Get-Asked)[-1] 'forget' 'The last thing asked of Hello: to remove its key'
}
Remove-Item -LiteralPath $hello -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'Windows Hello is turned on with the master password, opens the vault from the button and for whoever comes back, says yes to a program that wants a key, and is turned off again.'
