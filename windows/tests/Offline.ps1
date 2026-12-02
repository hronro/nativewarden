# The tests of the app that need no server: that it starts on a profile nobody has logged in
# to, shows the login form the core's state calls for, and passes on what the core says
# about what is typed into it.
#
# A build can succeed and the app still fall over as it starts, for want of a file beside
# it. This is also what notices that.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
. (Join-Path $PSScriptRoot 'Ui.ps1')
. (Join-Path $PSScriptRoot '..\version.ps1')

Invoke-Test $Platform $Configuration {
    Step 'looking at the login form'
    Wait-Until 'the login form' { Find 'Submit' }
    Assert-Equal (Get-Said 'Submit') 'Log in' 'The button that sends the form'
    Assert-True (Get-Said 'Server') 'the server field starts with the address the core gives as the usual one'
    Assert-True (-not (Test-Shown 'Code')) 'nothing asks for a code before there is a login to ask it for'
    Assert-True (-not (Test-Shown 'Cancel')) 'there is nothing to cancel yet'
    Assert-True (-not (Test-Shown 'AllowUnencrypted')) 'an encrypted address is not warned about'
    # The program carries the app's icon, which is what Windows shows for the program, and
    # its window says that it is the window's too, which is what the taskbar shows: a
    # window that says nothing is given the picture of any program. Asked for how many
    # icons a file has, Windows counts them, and asked for a window's icon, it hands over
    # the one the window was given, the large one or the small.
    # Asked of the file the app runs from, which for a package is not where it is started by name.
    $program = $script:App.Path
    Assert-True ([NwWindow]::ExtractIconEx($program, -1, [IntPtr]::Zero, [IntPtr]::Zero, 0) -ge 1) 'the program carries an icon'
    # And it says which version it is, the core's: what Windows shows of a program, and
    # what an installer and a package are named and numbered by.
    $says = (Get-Item -LiteralPath $program).VersionInfo
    Assert-Equal $says.ProductVersion (Get-NwVersion).Text 'The version the program says it is'
    Assert-Equal $says.FileDescription 'NativeWarden' 'What the program says it is'
    # The program asks Windows to load Visual C++'s runtime with it. A machine it is built
    # on has that, and one it is handed to may not, so a copy that is a folder brings it.
    # A package says that it needs it, and Windows sees to it.
    if ($program -notlike '*\WindowsApps\*') {
        foreach ($needed in 'vcruntime140.dll', 'msvcp140.dll') {
            Assert-True (Test-Path (Join-Path (Split-Path -Parent $program) $needed)) "the app's folder has $needed, which the program does not start without"
        }
    }
    # The app comes with `nw`, the command line, in a folder of its own inside the app's.
    # It says the same version, which is the core's as cargo built it in: so what the
    # scripts here read out of the core's manifest is what the core itself goes by.
    $nw = Join-Path (Split-Path -Parent $program) 'bin\nw.exe'
    Assert-True (Test-Path $nw) "the app comes with the command line, at $nw"
    Assert-Equal ((& $nw --version) -join '') "nw $((Get-NwVersion).Text)" 'What the command line that comes with the app says it is'
    $getIcon = 0x007F
    foreach ($which in 1, 0) {
        Assert-True ([NwWindow]::SendMessage([IntPtr]$script:App.MainWindowHandle, $getIcon, [IntPtr]$which, [IntPtr]::Zero) -ne [IntPtr]::Zero) "the window has an icon of its own, at size $which"
    }
    Save-Picture 'login'

    Step 'naming a server over plain HTTP'
    Set-Typed 'Server' 'http://vault.example.com'
    Wait-Until 'the warning about plain HTTP' { Test-Shown 'AllowUnencrypted' } 10
    Assert-True (Get-Reported 'ServerWarning') 'the warning says what is the matter'
    Save-Picture 'login-plain-http'
    Assert-True (-not (Test-Ticked 'AllowUnencrypted')) 'nothing has been said yet about meaning it'
    Invoke-Pressed 'AllowUnencrypted'
    Wait-Until 'the tick' { Test-Ticked 'AllowUnencrypted' } 10
    # This machine is not across a network, and an encrypted address is not plain.
    Set-Typed 'Server' 'http://localhost:8080'
    Wait-Until 'the warning to go for this machine' { -not (Test-Shown 'AllowUnencrypted') } 10
    Set-Typed 'Server' 'http://vault.example.com'
    Wait-Until 'the warning to come back' { Test-Shown 'AllowUnencrypted' } 10
    # The yes was to the address as it stood, which is the core's rule and not the form's.
    Assert-True (-not (Test-Ticked 'AllowUnencrypted')) 'a yes to one address is not a yes to the next'
    Invoke-Pressed 'AllowUnencrypted'
    Wait-Until 'the tick' { Test-Ticked 'AllowUnencrypted' } 10
    Set-Typed 'Server' 'http://vault.example.org'
    Wait-Until 'the tick to be taken back' { -not (Test-Ticked 'AllowUnencrypted') } 10
    Assert-True (Test-Shown 'AllowUnencrypted') 'the new address is one to warn about too'
    Set-Typed 'Server' 'https://vault.example.com'
    Wait-Until 'the warning to go for an encrypted address' { -not (Test-Shown 'AllowUnencrypted') } 10

    Step 'sending the form with nothing in it'
    Invoke-Pressed 'Submit'
    Wait-Until 'what the core says is wrong' { Get-Reported 'ProblemBar' } 20
    Assert-True ((Get-Reported 'ProblemBar') -like 'Something that was entered is not right.*') 'the problem is put in the app''s words, with the core''s particulars after them'
    Assert-True (-not (Test-Shown 'Code')) 'a login that never began asks for no code'
    Save-Picture 'login-problem'
}

# The app as it is unless told otherwise: with an icon in the notification area, by which
# it is found while it has no window. Closing its window then does not end it, starting it
# again brings the window back and starts no second copy, and it ends when it is told to.
$failure = $null
$script:Step = 'starting the app'
try {
    Start-App $Platform $Configuration @{ status_icon = $true }
    Wait-Until 'the login form' { Find 'Submit' }
    # Not called after the window: the name would be the one the helpers keep theirs under.
    $shown = $script:App.MainWindowHandle

    Step 'closing the window of an app that keeps an icon to be found by'
    $script:App.CloseMainWindow() | Out-Null
    Start-Sleep -Seconds 3
    $script:App.Refresh()
    Assert-True (-not $script:App.HasExited) 'the app goes on without its window'
    Assert-True (-not [NwWindow]::IsWindowVisible($shown)) 'the window is gone from the screen'

    Step 'starting the app again, which brings the one that is running forward'
    $again = Start-Process -FilePath $script:AppPath -PassThru
    Assert-True ($again.WaitForExit(20000)) 'the second copy ends by itself'
    Wait-Until 'the window back on the screen' { [NwWindow]::IsWindowVisible($shown) } 10
    Assert-True (Find 'Submit') 'it is the same window, with the same form'

    Step 'telling the app to end'
    $told = Start-Process -FilePath $script:AppPath -ArgumentList '--quit' -PassThru
    Assert-True ($told.WaitForExit(20000)) 'the copy that told it ends by itself'
    Assert-True ($script:App.WaitForExit(20000)) 'the app ends when it is told to'
    Assert-Equal $script:App.ExitCode 0 'The exit code of the app when it is told to end'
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

# The app as Windows starts it when its user signs in, which it is told by a word it is
# started with. With an icon to be found by, it starts there and shows no window until it
# is asked for one. Without the icon its window is there, as there is no other way to it.
$failure = $null
$script:Step = 'starting the app as Windows does at sign-in'
try {
    Start-App $Platform $Configuration @{ status_icon = $true } -Arguments '--at-sign-in' -WithoutWindow
    Start-Sleep -Seconds 6
    $script:App.Refresh()
    Assert-True (-not $script:App.HasExited) 'the app is running'
    Assert-True ($script:App.MainWindowHandle -eq 0) 'an app that Windows started, and that has an icon to be found by, shows no window'

    Step 'Windows starting it once more, which shows nothing either'
    $again = Start-Process -FilePath $script:AppPath -ArgumentList '--at-sign-in' -PassThru
    Assert-True ($again.WaitForExit(20000)) 'the second copy ends by itself'
    Start-Sleep -Seconds 3
    $script:App.Refresh()
    Assert-True (-not $script:App.HasExited) 'the app is still running'
    Assert-True ($script:App.MainWindowHandle -eq 0) 'and still shows no window'

    Step 'its user starting it, which brings the window it has not shown yet'
    $again = Start-Process -FilePath $script:AppPath -PassThru
    Assert-True ($again.WaitForExit(20000)) 'the copy the user started ends by itself'
    Wait-Window
    Wait-Until 'the login form, in a window that is shown for the first time' { Find 'Submit' }
    Assert-Equal (Get-Said 'Submit') 'Log in' 'The button that sends the form'

    Step 'telling the app to end'
    $told = Start-Process -FilePath $script:AppPath -ArgumentList '--quit' -PassThru
    Assert-True ($told.WaitForExit(20000)) 'the copy that told it ends by itself'
    Assert-True ($script:App.WaitForExit(20000)) 'the app ends when it is told to'
    Stop-App | Out-Null

    Step 'starting the app as Windows does, where it keeps no icon'
    Start-App $Platform $Configuration @{ status_icon = $false } -Arguments '--at-sign-in'
    Wait-Until 'the login form' { Find 'Submit' }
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
Write-Host 'The app starts, shows the login form, says what the core says, is one app that stays while it keeps its icon, and starts there without a window when Windows starts it.'
