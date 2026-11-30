# The tests of the app against a real server: logging in through the screen, with a second
# step, then locking, unlocking and logging out.
#
# They take an account that has two-step login with an authenticator, as
# `cargo run --package nw-testkit --example seed -- --two-factor` makes one and prints it:
# NW_TEST_SERVER, NW_TEST_EMAIL, NW_TEST_PASSWORD, and NW_TEST_CODE, which is good for about
# half a minute. `..\live-tests.ps1` makes the account and runs this.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
. (Join-Path $PSScriptRoot 'Ui.ps1')

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_EMAIL', 'NW_TEST_PASSWORD', 'NW_TEST_CODE') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        Write-Host "::error::$name is not set. See the top of this script."
        exit 1
    }
}
$server = $env:NW_TEST_SERVER
$email = $env:NW_TEST_EMAIL
$password = $env:NW_TEST_PASSWORD
$code = $env:NW_TEST_CODE
# Whether the server is one the core will not log in to without being told that plain HTTP
# is meant: a test server on another machine is.
$isPlain = $server -like 'http://*' -and $server -notmatch '^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)'

Invoke-Test $Platform $Configuration {
    Step 'entering the account'
    Wait-Until 'the login form' { Find 'Submit' }
    Set-Typed 'Server' $server
    Set-Typed 'Email' $email
    if ($isPlain) {
        Step 'being refused a login over plain HTTP that was not said to be meant'
        Wait-Until 'the warning about plain HTTP' { Test-Shown 'AllowUnencrypted' } 10
        Set-Typed 'Password' $password
        Invoke-Pressed 'Submit'
        Wait-Until 'the refusal' { Get-Reported 'ProblemBar' } 20
        Assert-True (-not (Test-Shown 'Code')) 'nothing was sent, so nothing asks for a code'
        Invoke-Pressed 'AllowUnencrypted'
    }

    Step 'logging in with a wrong master password'
    Set-Typed 'Password' 'not the master password'
    Invoke-Pressed 'Submit'
    Wait-Until 'the server''s refusal' { (Get-Reported 'ProblemBar') -like 'The email address or the master password is not right.*' } 60
    Save-Picture 'login-refused'

    Step 'logging in'
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the step for the code' { Test-Shown 'Code' } 60
    Assert-Equal (Get-Said 'Submit') 'Continue' 'The button that sends the form, at the second step'
    Assert-Equal (Get-Said 'Instructions') 'Enter the six-digit code from your authenticator app.' 'What the second step says to do'
    Assert-True (Test-Shown 'Cancel') 'a login that waits for a code can be abandoned'
    Assert-True (-not (Test-Shown 'Email')) 'the first step is out of the way'
    Assert-True (-not (Test-Shown 'Method')) 'one method is not a choice'
    Assert-True (-not (Get-Reported 'ProblemBar')) 'being asked for a code is not a problem'
    Save-Picture 'login-code'

    Step 'abandoning the login, and coming back to it'
    Invoke-Pressed 'Cancel'
    Wait-Until 'the first step again' { Test-Shown 'Email' } 20
    Assert-Equal (Get-Said 'Email') $email 'The address that was entered'
    if ($isPlain) {
        # Saying that plain HTTP is meant was said for the login that was abandoned.
        Assert-True (-not (Test-Ticked 'AllowUnencrypted')) 'the tick does not outlast the login it was given for'
        Invoke-Pressed 'AllowUnencrypted'
    }
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the step for the code' { Test-Shown 'Code' } 60

    Step 'giving a wrong code, and then the code'
    Set-Typed 'Code' '000000'
    Invoke-Pressed 'Submit'
    Wait-Until 'the code refused' { (Get-Reported 'ProblemBar') -like 'That code was not accepted.*' } 60
    Set-Typed 'Code' $code
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'LockVault' } 60
    Assert-Equal (Get-Said 'Account') $email 'Whose vault is open'
    Save-Picture 'vault'

    Step 'locking the vault'
    Invoke-Pressed 'LockVault'
    Wait-Until 'the locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Assert-Equal (Get-Said 'Account') $email 'Whose vault is locked'
    Assert-Equal (Get-Said 'AccountServer') $server 'Where it is kept'
    Save-Picture 'unlock'

    Step 'unlocking with a wrong master password, and then the right one'
    Set-Typed 'Password' 'not the master password'
    Invoke-Pressed 'Submit'
    Wait-Until 'the refusal' { Get-Reported 'ProblemBar' } 60
    Assert-Equal (Get-Reported 'ProblemBar') 'That is not the master password.' 'What the refusal says'
    Assert-True (-not (Find 'LockVault')) 'the vault is still locked'
    Save-Picture 'unlock-refused'
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'LockVault' } 60

    Step 'being asked before logging out, and saying no'
    Invoke-Pressed 'LogOut'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Log out' 'The button that says yes'
    Save-Picture 'log-out'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the question to go' { -not (Find 'PrimaryButton') } 10
    Assert-True (Find 'LockVault') 'the vault is still open'

    Step 'logging out'
    Invoke-Pressed 'LogOut'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the login form' { Test-Shown 'Email' } 30
    Assert-Equal (Get-Said 'Submit') 'Log in' 'The button that sends the form'
    Assert-Equal (Get-Said 'Email') '' 'The address field of a form nobody has filled in'
}
Write-Host 'Logging in with a second step, locking, unlocking and logging out all work against the server.'
