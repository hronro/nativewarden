# Runs the tests of the app that need a real server: makes two accounts on it with a few
# items each, one of them with two-step login, and has the app log in to them and use them
# through its screen.
#
# The server is the throwaway Vaultwarden of `core/test-server.sh`, started on a machine that
# has Docker and reached from this one. NW_TEST_SERVER says where it is:
#
#   $env:NW_TEST_SERVER = 'http://192.168.64.1:8181'
#   .\live-tests.ps1 -Platform ARM64
#
# Build the app first. NW_RENDER_DIR, if set, is where a picture of each screen is saved.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
if (-not $env:NW_TEST_SERVER) {
    Write-Host '::error::NW_TEST_SERVER is not set. See the top of this script.'
    exit 1
}

# The program that makes the account is built for this machine, with what the core is built with.
try {
    . (Join-Path $PSScriptRoot 'rust-env.ps1')
    Use-Rust ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64')
} catch {
    Write-Host "::error::$($_.Exception.Message)"
    exit 1
}

# The account with two-step login last: its code does not keep. So the program that makes
# the accounts is built first.
Push-Location (Join-Path $PSScriptRoot '..\core')
try {
    $ErrorActionPreference = 'Continue'
    cargo build --quiet --package nw-testkit --example seed 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 12
    if ($LASTEXITCODE -ne 0) { Write-Host '::error::The program that makes test accounts did not build.'; exit 1 }
    # A server looks for a website's icon the first time it is asked for one, and one that
    # is cut off from the internet takes most of a minute to give up and answer with a
    # placeholder. Asked here, before the account whose code does not keep is made, it has
    # its answer ready when the app asks.
    try {
        Invoke-WebRequest -Uri "$($env:NW_TEST_SERVER)/icons/github.com/icon.png" -UseBasicParsing -TimeoutSec 120 | Out-Null
    } catch {}
    $plain = cargo run --quiet --package nw-testkit --example seed 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Host '::error::No account could be made on the test server.'; exit 1 }
    $made = cargo run --quiet --package nw-testkit --example seed -- --two-factor --guarded 2>$null
    if ($LASTEXITCODE -ne 0) { Write-Host '::error::No account could be made on the test server.'; exit 1 }
    $ErrorActionPreference = 'Stop'
} finally {
    Pop-Location
}
$account = ($made -join "`n") | ConvertFrom-Json
$plain = ($plain -join "`n") | ConvertFrom-Json
$env:NW_TEST_PLAIN_EMAIL = $plain.email
$env:NW_TEST_PLAIN_PASSWORD = $plain.password
$env:NW_TEST_EMAIL = $account.email
$env:NW_TEST_PASSWORD = $account.password
$env:NW_TEST_CODE = $account.code

& (Join-Path $PSScriptRoot 'tests\Live.ps1') -Platform $Platform -Configuration $Configuration
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Windows Hello, where there is a build of the app in which it is stood in for: the tests
# cannot give Hello the PIN of whoever is signed in. See tests\Hello.ps1 for how it is built.
if (Test-Path (Join-Path $PSScriptRoot "$Platform\$Configuration-standins\NativeWarden\NativeWarden.exe")) {
    & (Join-Path $PSScriptRoot 'tests\Hello.ps1') -Platform $Platform -Configuration $Configuration
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    # Starting with Windows, in the same build: there the app keeps what it asks of Windows
    # where a test can look and Windows does not, so that nothing is started when this
    # machine is next signed in to. See tests\Startup.ps1.
    & (Join-Path $PSScriptRoot 'tests\Startup.ps1') -Platform $Platform -Configuration $Configuration
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host 'Windows Hello and starting with Windows were not tested: there is no build of the app with stand-ins.'
}

# Typing a login into another program's window, which presses the shortcut and has the
# app type for real: see tests\Typing.ps1. Last, since it makes logins in the account the
# tests before it count the items of.
& (Join-Path $PSScriptRoot 'tests\Typing.ps1') -Platform $Platform -Configuration $Configuration
exit $LASTEXITCODE
