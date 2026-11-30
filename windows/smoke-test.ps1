# Starts the app that was built, on a profile of its own, and checks that it comes up and
# that its window says what the core says of a profile nobody has logged in to. A build can
# succeed and the app still fall over as it starts, for want of a file beside it: this is
# what notices.
#
# It needs a desktop to show a window on, which the session of whoever is logged in has, and
# so has a GitHub runner.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes

$app = Join-Path $PSScriptRoot "$Platform\$Configuration\NativeWarden\NativeWarden.exe"
if (-not (Test-Path $app)) {
    Write-Error "The app is not at $app. Build it first."
    exit 1
}

# Nothing of the user's is opened, and nothing is left behind.
$data = Join-Path ([IO.Path]::GetTempPath()) ("nw-smoke-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$env:NW_DATA_DIR = $data
$process = Start-Process -FilePath $app -PassThru
$failure = $null
try {
    $deadline = (Get-Date).AddSeconds(60)
    while ($process.MainWindowHandle -eq 0) {
        if ($process.HasExited) { throw "The app ended as it started, with exit code $($process.ExitCode)." }
        if ((Get-Date) -gt $deadline) { throw 'The app showed no window within a minute.' }
        Start-Sleep -Milliseconds 250
        $process.Refresh()
    }

    # What the window says, read the way a screen reader reads it.
    $window = [Windows.Automation.AutomationElement]::FromHandle($process.MainWindowHandle)
    $named = New-Object Windows.Automation.PropertyCondition ([Windows.Automation.AutomationElement]::AutomationIdProperty), 'Status'
    $said = $null
    while (-not $said) {
        if ($process.HasExited) { throw "The app ended with exit code $($process.ExitCode) before it said anything." }
        if ((Get-Date) -gt $deadline) { throw 'The window said nothing of the vault within a minute.' }
        $status = $window.FindFirst([Windows.Automation.TreeScope]::Descendants, $named)
        if ($status) { $said = $status.Current.Name }
        if (-not $said) { Start-Sleep -Milliseconds 250 }
    }
    Write-Host "The window says: $said"
    if ($said -ne 'Nobody is logged in.') { throw "That is not what a profile nobody has logged in to shows." }

    # Closed as a user closes it, it ends by itself.
    $process.CloseMainWindow() | Out-Null
    if (-not $process.WaitForExit(15000)) { throw 'The app did not end when its window was closed.' }
    if ($process.ExitCode -ne 0) { throw "The app ended with exit code $($process.ExitCode)." }
} catch {
    $failure = $_.Exception.Message
} finally {
    if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force }
    Remove-Item -LiteralPath $data -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failure) {
    Write-Host "::error::$failure"
    Write-Error $failure
    exit 1
}
Write-Host 'The app starts, shows what the core says, and ends when it is closed.'
