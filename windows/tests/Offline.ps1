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

Invoke-Test $Platform $Configuration {
    Step 'looking at the login form'
    Wait-Until 'the login form' { Find 'Submit' }
    Assert-Equal (Get-Said 'Submit') 'Log in' 'The button that sends the form'
    Assert-True (Get-Said 'Server') 'the server field starts with the address the core gives as the usual one'
    Assert-True (-not (Test-Shown 'Code')) 'nothing asks for a code before there is a login to ask it for'
    Assert-True (-not (Test-Shown 'Cancel')) 'there is nothing to cancel yet'
    Assert-True (-not (Test-Shown 'AllowUnencrypted')) 'an encrypted address is not warned about'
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
Write-Host 'The app starts, shows the login form, and says what the core says.'
