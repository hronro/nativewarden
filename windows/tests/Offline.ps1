# Offline UI tests (no server required): verifies clean startup, icons, version metadata,
# bundled dependencies, no stray shortcut tooltips, login form validation, single-instance
# tray behavior, and silent sign-in startup (`--at-sign-in`).
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
. (Join-Path $PSScriptRoot 'Ui.ps1')
. (Join-Path $PSScriptRoot '..\version.ps1')

Invoke-Test $Platform $Configuration {
    Step 'checking login screen, icons, version, and bundled files'
    Wait-Until 'login form' { Find 'Submit' }
    Assert-Equal (Get-Said 'Submit') 'Log in' 'Submit button label'
    Assert-True (Get-Said 'Server') 'server field has default URL'
    Assert-True (-not (Test-Shown 'Code')) 'two-step code field is hidden initially'
    Assert-True (-not (Test-Shown 'Cancel')) 'Cancel button is hidden initially'
    Assert-True (-not (Test-Shown 'AllowUnencrypted')) 'HTTPS server shows no unencrypted warning'
    # Verify the executable embeds the app icon and the window sets its large/small icons.
    $program = $script:App.Path
    Assert-True ([NwWindow]::ExtractIconEx($program, -1, [IntPtr]::Zero, [IntPtr]::Zero, 0) -ge 1) 'executable embeds an icon'
    # Verify Win32 version resources match core/Cargo.toml.
    $says = (Get-Item -LiteralPath $program).VersionInfo
    Assert-Equal $says.ProductVersion (Get-NwVersion).Text 'Executable ProductVersion'
    Assert-Equal $says.FileDescription 'NativeWarden' 'Executable FileDescription'
    # Unpackaged builds must bundle the MSVC CRT DLLs; packaged builds declare VCLibs.
    if ($program -notlike '*\WindowsApps\*') {
        foreach ($needed in 'vcruntime140.dll', 'msvcp140.dll') {
            Assert-True (Test-Path (Join-Path (Split-Path -Parent $program) $needed)) "bundled $needed exists"
        }
    }
    # Verify bundled nw.exe exists and reports the same version.
    $nw = Join-Path (Split-Path -Parent $program) 'bin\nw.exe'
    Assert-True (Test-Path $nw) "bundled nw.exe exists at $nw"
    Assert-Equal ((& $nw --version) -join '') "nw $((Get-NwVersion).Text)" 'Bundled nw --version output'
    $getIcon = 0x007F
    foreach ($which in 1, 0) {
        Assert-True ([NwWindow]::SendMessage([IntPtr]$script:App.MainWindowHandle, $getIcon, [IntPtr]$which, [IntPtr]::Zero) -ne [IntPtr]::Zero) "window has icon for ICON size $which"
    }
    Save-Picture 'login'

    Step 'resting the pointer on the window opens no shortcut tooltip'
    # Window-wide shortcuts such as Ctrl+F belong to no control, so WinUI must not show them
    # as a tooltip wherever the pointer rests. Each spot is entered from outside the window.
    $rect = New-Object NwWindow+RECT
    [NwWindow]::GetWindowRect($script:App.MainWindowHandle, [ref]$rect) | Out-Null
    foreach ($spot in @(0.5, 0.5), @(0.15, 0.5), @(0.5, 0.92)) {
        Move-PointerAway -Seen
        Start-Sleep -Milliseconds 500
        $x = [int]($rect.Left + ($rect.Right - $rect.Left) * $spot[0])
        $y = [int]($rect.Top + ($rect.Bottom - $rect.Top) * $spot[1])
        foreach ($nudge in 0..3) {
            Move-Mouse ($x + $nudge) $y
            Start-Sleep -Milliseconds 50
        }
        Start-Sleep -Milliseconds 2000
        $tips = Get-ToolTips
        Assert-True ($tips.Count -eq 0) "no tooltip at ($x, $y), but saw: $($tips -join ', ')"
    }
    Move-PointerAway -Seen

    Step 'testing unencrypted HTTP server warning'
    Set-Typed 'Server' 'http://vault.example.com'
    Wait-Until 'plain HTTP warning' { Test-Shown 'AllowUnencrypted' } 10
    Assert-True (Get-Reported 'ServerWarning') 'warning banner displays message'
    Save-Picture 'login-plain-http'
    Assert-True (-not (Test-Ticked 'AllowUnencrypted')) 'override checkbox starts unchecked'
    Invoke-Pressed 'AllowUnencrypted'
    Wait-Until 'override checkbox checked' { Test-Ticked 'AllowUnencrypted' } 10
    # Loopback HTTP and HTTPS URLs should clear the warning.
    Set-Typed 'Server' 'http://localhost:8080'
    Wait-Until 'warning hidden for localhost' { -not (Test-Shown 'AllowUnencrypted') } 10
    Set-Typed 'Server' 'http://vault.example.com'
    Wait-Until 'warning shown again for remote HTTP' { Test-Shown 'AllowUnencrypted' } 10
    # Unencrypted override must reset whenever the server URL changes.
    Assert-True (-not (Test-Ticked 'AllowUnencrypted')) 'override resets when URL changes'
    Invoke-Pressed 'AllowUnencrypted'
    Wait-Until 'override checkbox checked' { Test-Ticked 'AllowUnencrypted' } 10
    Set-Typed 'Server' 'http://vault.example.org'
    Wait-Until 'override unchecked on new HTTP host' { -not (Test-Ticked 'AllowUnencrypted') } 10
    Assert-True (Test-Shown 'AllowUnencrypted') 'warning stays visible for new HTTP host'
    Set-Typed 'Server' 'https://vault.example.com'
    Wait-Until 'warning hidden for HTTPS' { -not (Test-Shown 'AllowUnencrypted') } 10

    Step 'submitting empty login form'
    Invoke-Pressed 'Submit'
    Wait-Until 'validation error' { Get-Reported 'ProblemBar' } 20
    Assert-True ((Get-Reported 'ProblemBar') -like 'Please check your input and try again.*') 'error banner reports invalid input'
    Assert-True (-not (Test-Shown 'Code')) 'two-step code field remains hidden'
    Save-Picture 'login-problem'

    Step 'choosing and entering a proxy before logging in'
    Invoke-Pressed 'ProxySettings'
    Wait-Until 'choice of proxy' { Test-Shown 'ProxySystem' } 10
    Assert-True (Test-Selection 'ProxySystem') 'the system proxy is used at first'
    Assert-True (-not (Test-Shown 'ProxyHost')) 'no fields to fill in for the system proxy'
    Assert-True (-not (Get-Reported 'ProxyProblem')) 'the problem with the login is not shown in the form'
    Save-Picture 'proxy-system'
    Select-Control 'ProxyManual'
    Wait-Until 'fields for a manual proxy' { Test-Shown 'ProxyHost' } 10
    Assert-True (Test-Shown 'ProxyWaiting') 'a proxy not saved yet is not used'
    # SOCKS 4 has no user names and passwords.
    Select-Chosen (Need 'ProxyKind') 'SOCKS 4'
    Wait-Until 'login fields hidden for SOCKS 4' { -not (Test-Shown 'ProxyUsername') -and -not (Test-Shown 'ProxyPassword') } 10
    Select-Chosen (Need 'ProxyKind') 'SOCKS 5'
    Wait-Until 'login fields shown for SOCKS 5' { Test-Shown 'ProxyUsername' } 10
    # What can't be a proxy is refused, and stays in the fields to be corrected.
    Set-Typed 'ProxyHost' 'proxy.example'
    Set-Typed 'ProxyPort' 'ten'
    Set-Typed 'ProxyUsername' 'alice'
    Set-Typed 'ProxyPassword' 's3cret'
    Invoke-Pressed 'ProxySave'
    Wait-Until 'refused port' { (Get-Reported 'ProxyProblem') -like '*port*' } 10
    Assert-Equal (Get-Said 'ProxyPort') 'ten' 'Port after it was refused'
    Assert-Equal (Get-Chosen 'ProxyKind') 'SOCKS 5' 'Type after the port was refused'
    Save-Picture 'proxy-refused'
    Set-Typed 'ProxyPort' ''
    Invoke-Pressed 'ProxySave'
    Wait-Until 'saved proxy' { -not (Test-Shown 'ProxyWaiting') } 10
    Assert-True (-not (Get-Reported 'ProxyProblem')) 'the problem is gone once saved'
    Assert-Equal (Get-Said 'ProxyPort') '1080' 'Port filled in when none was entered'
    Save-Picture 'proxy-manual'

    Step 'a proxy that is down is said to be the problem'
    # Nothing listens on a port that was just given up.
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $listener.Stop()
    Set-Typed 'ProxyHost' '127.0.0.1'
    Set-Typed 'ProxyPort' "$port"
    Set-Typed 'ProxyUsername' ''
    Invoke-Pressed 'ProxySave'
    Wait-Until 'new address saved' { -not (Get-Reported 'ProxyProblem') } 10
    Invoke-Pressed 'CloseButton'
    Wait-Until 'dialog closed' { -not (Find 'ProxySystem') } 10
    Set-Typed 'Server' 'https://vault.invalid'
    Set-Typed 'Email' 'nobody@example.com'
    Set-Typed 'Password' 'not a real password'
    Invoke-Pressed 'Submit'
    Wait-Until 'proxy problem' { (Get-Reported 'ProblemBar') -like '*through your proxy*Check that the proxy is running*' } 30
    Save-Picture 'login-proxy-problem'
    Invoke-Pressed 'ProxySettings'
    Wait-Until 'same problem in the form' { (Get-Reported 'ProxyProblem') -like '*through your proxy*' } 10
    Select-Control 'ProxySystem'
    Wait-Until 'problem gone with another choice' { -not (Get-Reported 'ProxyProblem') } 10
    Invoke-Pressed 'CloseButton'
    Wait-Until 'dialog closed' { -not (Find 'ProxySystem') } 10
    Assert-True (-not (Get-Reported 'ProblemBar')) 'login page no longer reports the proxy'
}

# Verify tray icon and single-instance behavior: closing hides the window instead of
# exiting, a second launch restores the window, and `--quit` exits cleanly.
$failure = $null
$script:Step = 'starting the app'
try {
    Start-App $Platform $Configuration @{ status_icon = $true }
    Wait-Until 'login form' { Find 'Submit' }
    $shown = $script:App.MainWindowHandle

    Step 'closing window keeps app running in system tray'
    $script:App.CloseMainWindow() | Out-Null
    Start-Sleep -Seconds 3
    $script:App.Refresh()
    Assert-True (-not $script:App.HasExited) 'app stays running after closing window'
    Assert-True (-not [NwWindow]::IsWindowVisible($shown)) 'window is hidden'

    Step 'second launch activates existing window'
    $again = Start-Process -FilePath $script:AppPath -PassThru
    Assert-True ($again.WaitForExit(20000)) 'second instance exits promptly'
    Wait-Until 'existing window restored' { [NwWindow]::IsWindowVisible($shown) } 10
    Assert-True (Find 'Submit') 'restored window still shows login form'

    Step 'quitting via --quit'
    $told = Start-Process -FilePath $script:AppPath -ArgumentList '--quit' -PassThru
    Assert-True ($told.WaitForExit(20000)) 'quit launcher exits promptly'
    Assert-True ($script:App.WaitForExit(20000)) 'running app exits cleanly'
    Assert-Equal $script:App.ExitCode 0 'Exit code after --quit'
} catch {
    $failure = "During $($script:Step): $($_.Exception.Message)"
    try { Save-Picture 'failed' } catch {}
} finally {
    Stop-App | Out-Null
}
if ($failure) {
    Write-Host "::error::$failure"
    exit 1
}

# Verify sign-in startup (`--at-sign-in`): starts hidden in the tray when status_icon is on,
# shows the window on a user launch, or shows immediately when status_icon is off.
$failure = $null
$script:Step = 'starting the app with --at-sign-in'
try {
    Start-App $Platform $Configuration @{ status_icon = $true } -Arguments '--at-sign-in' -WithoutWindow
    Start-Sleep -Seconds 6
    $script:App.Refresh()
    Assert-True (-not $script:App.HasExited) 'app is running'
    Assert-True ($script:App.MainWindowHandle -eq 0) 'starts without a window when status_icon is enabled'

    Step 'second --at-sign-in launch keeps window hidden'
    $again = Start-Process -FilePath $script:AppPath -ArgumentList '--at-sign-in' -PassThru
    Assert-True ($again.WaitForExit(20000)) 'second --at-sign-in instance exits'
    Start-Sleep -Seconds 3
    $script:App.Refresh()
    Assert-True (-not $script:App.HasExited) 'app is still running'
    Assert-True ($script:App.MainWindowHandle -eq 0) 'window remains hidden'

    Step 'user launch opens the hidden window'
    $again = Start-Process -FilePath $script:AppPath -PassThru
    Assert-True ($again.WaitForExit(20000)) 'second instance exits'
    Wait-Window
    Wait-Until 'login form in newly shown window' { Find 'Submit' }
    Assert-Equal (Get-Said 'Submit') 'Log in' 'Submit button label'

    Step 'quitting via --quit'
    $told = Start-Process -FilePath $script:AppPath -ArgumentList '--quit' -PassThru
    Assert-True ($told.WaitForExit(20000)) 'quit launcher exits'
    Assert-True ($script:App.WaitForExit(20000)) 'running app exits cleanly'
    Stop-App | Out-Null

    Step '--at-sign-in with tray icon disabled opens window immediately'
    Start-App $Platform $Configuration @{ status_icon = $false } -Arguments '--at-sign-in'
    Wait-Until 'login form' { Find 'Submit' }
    $ended = Stop-App
    Assert-Equal $ended 0 'Exit code on close'
} catch {
    $failure = "During $($script:Step): $($_.Exception.Message)"
    try { Save-Picture 'failed' } catch {}
} finally {
    Stop-App | Out-Null
}
if ($failure) {
    Write-Host "::error::$failure"
    exit 1
}
Write-Host 'Offline tests passed.'
