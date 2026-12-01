# The tests of the app against a real server: logging in through the screen, with a second
# step; then the open vault, with its places, its items, an item's fields and what is done
# with them, the search, and an item that asks for the master password again; then locking,
# unlocking and logging out.
#
# They take an account that has two-step login with an authenticator and an item that asks
# for the master password, as
# `cargo run --package nw-testkit --example seed -- --two-factor --guarded` makes one and
# prints it: NW_TEST_SERVER, NW_TEST_EMAIL, NW_TEST_PASSWORD, and NW_TEST_CODE, which is
# good for about half a minute. And they take a second account, without two-step login, as
# the same program makes one when it is given nothing: NW_TEST_PLAIN_EMAIL and
# NW_TEST_PLAIN_PASSWORD. `..\live-tests.ps1` makes the accounts and runs this.
#
# Copying is tested with the clipboard of whoever runs this: what is on it is replaced.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
. (Join-Path $PSScriptRoot 'Ui.ps1')

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_EMAIL', 'NW_TEST_PASSWORD', 'NW_TEST_CODE', 'NW_TEST_PLAIN_EMAIL', 'NW_TEST_PLAIN_PASSWORD') {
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

# The places are told from the rows of the list beside them by what they are named in the XAML.
$aPlace = 'Place*'
# How a value that is kept back is drawn. Spelled by number, as are the other characters
# that are not ASCII: this script is read by a PowerShell that takes it for the system's
# code page.
$concealed = [string][char]0x2022 * 8
$middleDot = [char]0x00B7
$openQuote = [char]0x201C
$enDash = [char]0x2013
$closeQuote = [char]0x201D
# How long a secret is left on the clipboard in this test, in seconds: a setting of the
# profile, which the core tells the app.
$clearAfter = 10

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
    Wait-Until 'the open vault' { Find 'Items' } 60
    Assert-Equal (Get-Said 'AccountName') $email 'Whose vault is open'

    Step 'looking at what is in the vault'
    Wait-Until 'the items' { (Get-Listed 'Items').Count -eq 4 } 30
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Example, GitHub, Sealed, Wifi' 'The items, in the order the core has them'
    Assert-True (Test-Selected 'Places' 'All items' $aPlace) 'the place that is shown is the one the core says is'
    Assert-True (Test-Shown 'NoSelection') 'no item is selected before one is chosen'
    Save-Picture 'vault'

    Step 'having a copied secret stay ten seconds, which is set with the vault open'
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Test-Shown 'Setting0' } 10
    Assert-True (-not (Test-Path (Join-Path $script:Profile 'settings.json'))) 'nothing is written down until something is set'
    Select-Chosen 'Setting2' "$clearAfter seconds"
    Wait-Until 'the change written down' { (Get-WrittenSettings).clear_clipboard_secs -eq $clearAfter } 10
    Assert-True ((Get-WrittenSettings).signature -like 'v1.*') 'what is written down is signed'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'the vault again' { Test-Shown 'Items' } 10

    Step 'choosing a place'
    Select-Listed 'Places' 'Secure notes' $aPlace
    Wait-Until 'the notes' { ((Get-Listed 'Items') -join ', ') -eq 'Wifi' } 10
    Select-Listed 'Places' 'Work' $aPlace
    Wait-Until 'what is in the folder' { ((Get-Listed 'Items') -join ', ') -eq 'GitHub' } 10
    Select-Listed 'Places' 'Trash' $aPlace
    Wait-Until 'the empty trash' { Test-Shown 'NothingListed' } 10
    Assert-Equal (Get-Said 'NothingListed') 'The trash is empty' 'What a place with nothing in it says'
    Assert-Equal (Get-Listed 'Items').Count 0 'The number of items in the trash'
    Save-Picture 'vault-empty'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'everything again' { (Get-Listed 'Items').Count -eq 4 } 10
    Assert-True (-not (Test-Shown 'NothingListed')) 'a place with items in it says nothing else'

    Step 'selecting an item'
    Select-Listed 'Items' 'GitHub'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'GitHub' } 15
    Assert-Equal (Get-Said 'DetailPlace') "Login $middleDot Work" 'What the item is and where it is kept'
    Assert-Equal (Get-Said 'Field0.Label') 'Username' 'What the first field is'
    Assert-Equal (Get-Said 'Field0.Value') 'octocat' 'The username'
    Assert-Equal (Get-Said 'Field1.Label') 'Password' 'What the second field is'
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'The password, before it is asked for'
    Assert-Equal (Get-Said 'Field3.Value') 'https://github.com/login' 'The address'
    Assert-True (Find 'Field3.Open') 'an address of a website can be opened'
    Assert-True (-not (Find 'Field0.Open')) 'a username is nothing to open'
    Assert-Equal (Get-Said 'Field4.Label') 'API key' 'The name the user gave a field'
    Assert-Equal (Get-Said 'Field4.Value') $concealed 'A hidden field, before it is asked for'
    Assert-Equal (Get-Said 'Field5.Value') 'A sample login.' 'The notes'

    Step 'seeing the icon of an item''s website'
    Wait-Until 'the icon beside the item' { Find 'DetailIcon' } 120
    Assert-True (Find 'RowIcon') 'the list shows the icon too'
    Save-Picture 'vault-item'

    Step 'watching the code of the moment'
    Assert-Equal (Get-Said 'Field2.Label') 'Verification code' 'What the third field is'
    Assert-True ((Get-Said 'Field2.Value') -match '^\d{3} \d{3}$') 'the code is shown, in two halves'
    Assert-True (-not (Test-Shown 'Field2.Reveal')) 'a code that is showing is not asked for'
    $left = Get-Said 'Field2.Time'
    Assert-True ($left -match '^\d+ s$') 'how long the code is good for is said'
    Wait-Until 'the time to count down' { (Get-Said 'Field2.Time') -ne $left } 10

    Step 'showing and hiding the password'
    Assert-Equal (Find 'Field1.Reveal').Current.Name 'Show' 'What the button beside a hidden password does'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'the password' { (Get-Said 'Field1.Value') -eq 'correct horse battery staple' } 10
    Assert-Equal (Find 'Field1.Reveal').Current.Name 'Hide' 'What the button beside a shown password does'
    Assert-Equal (Get-Said 'Field4.Value') $concealed 'The other hidden field, which was not asked for'
    Save-Picture 'vault-revealed'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'the password hidden again' { (Get-Said 'Field1.Value') -eq $concealed } 10

    Step 'copying'
    Assert-Equal (Find 'Field0.Copy').Current.Name 'Copy' 'What the button beside a field does'
    Invoke-Pressed 'Field0.Copy'
    Wait-Until 'the button to say it copied' { (Find 'Field0.Copy').Current.Name -eq 'Copied' } 5
    Wait-Until 'the username on the clipboard' { (Get-Copied) -eq 'octocat' } 10
    Wait-Until 'the button to offer copying again' { (Find 'Field0.Copy').Current.Name -eq 'Copy' } 10
    Invoke-Pressed 'Field2.Copy'
    Wait-Until 'the code on the clipboard, as it is typed' { (Get-Copied) -match '^\d{6}$' } 10
    Assert-True (Find 'Field5.Copy') 'notes can be copied'

    Step 'copying a secret, which does not stay on the clipboard'
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'the password on the clipboard' { (Get-Copied) -eq 'correct horse battery staple' } 10
    Wait-Until 'the clipboard to be cleared' { -not (Get-Copied) } ($clearAfter + 10)
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'the password on the clipboard' { (Get-Copied) -eq 'correct horse battery staple' } 10
    Set-Copied 'copied by somebody else since'
    Start-Sleep -Seconds ($clearAfter + 3)
    Assert-Equal (Get-Copied) 'copied by somebody else since' 'What somebody copied after the secret, once the secret''s time is up'
    Invoke-Pressed 'Field0.Copy'
    Wait-Until 'the username on the clipboard' { (Get-Copied) -eq 'octocat' } 10
    Start-Sleep -Seconds ($clearAfter + 3)
    Assert-Equal (Get-Copied) 'octocat' 'What was copied that is no secret, after the time a secret has'

    Step 'searching'
    Set-Searched 'wifi'
    Wait-Until 'what matches' { ((Get-Listed 'Items') -join ', ') -eq 'Wifi' } 10
    Set-Searched 'nothing like this'
    Wait-Until 'nothing to match' { Test-Shown 'NothingListed' } 10
    Assert-Equal (Get-Said 'NothingListed') "No results for $($openQuote)nothing like this$closeQuote" 'What a search that finds nothing says'
    Assert-Equal (Get-Listed 'Items').Count 0 'The number of items that match'
    Save-Picture 'vault-nothing-found'
    Set-Searched ''
    Wait-Until 'everything again' { (Get-Listed 'Items').Count -eq 4 } 10

    Step 'asking an item that wants the master password again for its password, and then not giving it'
    Select-Listed 'Items' 'Sealed'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Sealed' } 15
    Assert-Equal (Get-Said 'Field0.Value') 'keeper' 'What the item does not conceal'
    Assert-True (-not (Find 'AskPassword')) 'looking at the item asks for nothing'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'the question' { Find 'AskPassword' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Continue' 'The button that gives the master password'
    Save-Picture 'ask-password'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the question to go' { -not (Find 'AskPassword') } 10
    Start-Sleep -Seconds 1
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'The password of an item whose question was not answered'

    Step 'giving a wrong master password, and then the right one'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'the question' { Find 'AskPassword' } 10
    Assert-True (-not (Find 'AskPasswordWrong')) 'a question that is asked anew says nothing of the last one'
    Set-Typed 'AskPassword' 'not the master password'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the question again, saying that was wrong' { Find 'AskPasswordWrong' } 60
    Assert-Equal (Get-Reported 'AskPasswordWrong') 'That is not the master password.' 'What a wrong answer is told'
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'The password, after a wrong master password'
    Save-Picture 'ask-password-wrong'
    Set-Typed 'AskPassword' $password
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the password, which is what was wanted' { (Get-Said 'Field1.Value') -eq 'under seal' } 60
    Assert-True (-not (Find 'AskPassword')) 'the question is over'

    Step 'not being asked again while the item stays open'
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'the password on the clipboard' { (Get-Copied) -eq 'under seal' } 10
    Assert-True (-not (Find 'AskPassword')) 'what was given once holds for the item while it is open'

    Step 'being asked again once the item has been left'
    Select-Listed 'Items' 'Wifi'
    Wait-Until 'the other item' { (Get-Said 'DetailName') -eq 'Wifi' } 15
    Assert-Equal (Get-Said 'DetailPlace') 'Secure note' 'What the other item is'
    Select-Listed 'Items' 'Sealed'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Sealed' } 15
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'The password of the item, opened anew'
    Set-Copied 'not the password'
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'the question' { Find 'AskPassword' } 10
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the question to go' { -not (Find 'AskPassword') } 10
    Start-Sleep -Seconds 1
    Assert-Equal (Get-Copied) 'not the password' 'The clipboard, after a copy that was not allowed'

    Step 'reading the one line about the vault'
    Assert-True ((Get-Said 'Status') -like 'Synced *') 'the line says when the vault was last fetched'
    Assert-True (-not (Get-Reported 'ProblemBar')) 'nothing has gone wrong'

    Step 'marking an item as a favourite, and no longer'
    Select-Listed 'Items' 'Example'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Example' } 15
    Assert-True (-not (Test-Ticked 'CommandFavorite')) 'it is no favourite to begin with'
    Assert-True (-not (Test-Shown 'CommandRestore')) 'an item that is not in the trash offers no way out of it'
    Assert-True (Test-Shown 'DetailDates') 'when it was made and changed is said'
    Invoke-Pressed 'CommandFavorite'
    Wait-Until 'the item to be a favourite' { Test-Ticked 'CommandFavorite' } 30
    Select-Listed 'Places' 'Favorites' $aPlace
    Wait-Until 'the favourites' { ((Get-Listed 'Items') -join ', ') -eq 'Example' } 10
    Save-Picture 'vault-favorite'
    Invoke-Pressed 'CommandFavorite'
    Wait-Until 'no favourites' { (Get-Said 'NothingListed') -eq 'No favorites' -and (Test-Shown 'NothingListed') } 30
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'everything again' { (Get-Listed 'Items').Count -eq 4 } 10

    Step 'attaching a file to an item, saving a copy of it, and taking it off'
    $attached = Join-Path ([IO.Path]::GetTempPath()) ('nw-attached-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    $copy = Join-Path ([IO.Path]::GetTempPath()) ('nw-copy-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    [IO.File]::WriteAllText($attached, 'what the file says')
    Select-Listed 'Items' 'GitHub'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'GitHub' } 15
    Assert-True (-not (Find 'Attachment0.Name')) 'it has no files to begin with'
    Invoke-More 'CommandAttach'
    Set-FileChosen $attached
    Wait-Until 'the file on the item' { (Get-Said 'Attachment0.Name') -eq (Split-Path $attached -Leaf) } 60
    Assert-True (Test-Shown 'Attachment0.Size') 'the size of the file is said'
    Save-Picture 'vault-attachment'
    Invoke-Pressed 'Attachment0.Save'
    Set-FileChosen $copy
    Wait-Until 'the copy' { (Test-Path $copy) -and ((Get-Content $copy -Raw) -eq 'what the file says') } 60
    Invoke-Pressed 'Attachment0.Remove'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Remove' 'The button that says yes'
    Assert-True ((Get-Said 'ConfirmBody') -like ('*' + (Split-Path $attached -Leaf) + '*')) 'the question names the file'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the question to go' { -not (Find 'PrimaryButton') } 10
    Assert-True (Find 'Attachment0.Name') 'a no leaves the file where it is'
    Invoke-Pressed 'Attachment0.Remove'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the file to go' { -not (Find 'Attachment0.Name') } 60
    Remove-Item -LiteralPath $attached, $copy -Force -ErrorAction SilentlyContinue

    Step 'looking at a password an item had before'
    Select-Listed 'Items' 'Sealed'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Sealed' } 15
    Assert-True ((Get-Said 'Past0.Label') -like 'Until *') 'it says until when the item had it'
    Assert-Equal (Get-Said 'Past0.Value') $concealed 'A past password, before it is asked for'
    Invoke-Pressed 'Past0.Reveal'
    Wait-Until 'the question for the master password' { Find 'AskPassword' } 10
    Set-Typed 'AskPassword' $password
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the past password, which is what was wanted' { (Get-Said 'Past0.Value') -eq 'under wraps' } 60
    Assert-Equal (Find 'Past0.Reveal').Current.Name 'Hide' 'What the button beside a shown past password does'
    Save-Picture 'vault-history'
    Invoke-Pressed 'Past0.Copy'
    Wait-Until 'the past password on the clipboard' { (Get-Copied) -eq 'under wraps' } 10
    Invoke-Pressed 'Past0.Reveal'
    Wait-Until 'the past password hidden again' { (Get-Said 'Past0.Value') -eq $concealed } 10

    Step 'moving an item to the trash, and taking it out again'
    Select-Listed 'Items' 'Example'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Example' } 15
    Invoke-Pressed 'CommandTrash'
    Wait-Until 'the item gone from the list' { ((Get-Listed 'Items') -join ', ') -eq 'GitHub, Sealed, Wifi' } 30
    Assert-True (-not (Find 'PrimaryButton')) 'moving to the trash is not asked about'
    Select-Listed 'Places' 'Trash' $aPlace
    Wait-Until 'the item in the trash' { ((Get-Listed 'Items') -join ', ') -eq 'Example' } 10
    Select-Listed 'Items' 'Example'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Example' } 15
    Assert-Equal (Get-Said 'DetailPlace') "Login $middleDot In trash" 'What the item is and where it is'
    Assert-True (Test-Shown 'CommandRestore') 'an item in the trash can be taken out of it'
    Assert-True (Test-Shown 'CommandDelete') 'and deleted for good'
    Assert-True (-not (Test-Shown 'CommandTrash')) 'and not moved to where it is'
    Assert-True (-not (Test-Shown 'CommandFavorite')) 'and is nobody''s favourite'
    Save-Picture 'vault-trash'
    Invoke-Pressed 'CommandRestore'
    Wait-Until 'the empty trash' { (Get-Listed 'Items').Count -eq 0 } 30
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'everything again' { (Get-Listed 'Items').Count -eq 4 } 10

    Step 'deleting an item for good, after being asked'
    Select-Listed 'Items' 'Example'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Example' } 15
    Invoke-Pressed 'CommandTrash'
    Wait-Until 'the item gone from the list' { (Get-Listed 'Items').Count -eq 3 } 30
    Select-Listed 'Places' 'Trash' $aPlace
    Wait-Until 'the item in the trash' { ((Get-Listed 'Items') -join ', ') -eq 'Example' } 10
    Select-Listed 'Items' 'Example'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Example' } 15
    Invoke-Pressed 'CommandDelete'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Delete' 'The button that says yes'
    Assert-True ((Get-Said 'ConfirmBody') -like '*Example*') 'the question names the item'
    Save-Picture 'delete'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the question to go' { -not (Find 'PrimaryButton') } 10
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Example' 'What is in the trash after a no'
    Invoke-Pressed 'CommandDelete'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the empty trash' { (Get-Listed 'Items').Count -eq 0 } 30
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'what is left' { ((Get-Listed 'Items') -join ', ') -eq 'GitHub, Sealed, Wifi' } 10

    Step 'being asked for the master password before an item that wants it is thrown away'
    Select-Listed 'Items' 'Wifi'
    Wait-Until 'another item' { (Get-Said 'DetailName') -eq 'Wifi' } 15
    Select-Listed 'Items' 'Sealed'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Sealed' } 15
    Invoke-Pressed 'CommandTrash'
    Wait-Until 'the question for the master password' { Find 'AskPassword' } 10
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the question to go' { -not (Find 'AskPassword') } 10
    Start-Sleep -Seconds 1
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'GitHub, Sealed, Wifi' 'What is listed after the question was not answered'

    Step 'making a login'
    Assert-True (-not (Test-Shown 'Save')) 'no editor is open'
    Invoke-Pressed 'NewButton'
    Wait-Until 'the kinds there are to make' { Find 'NewLogin' } 10
    foreach ($kind in 'NewSecureNote', 'NewCard', 'NewIdentity', 'NewSshKey') {
        Assert-True (Find $kind) "the menu offers $kind"
    }
    Invoke-Pressed 'NewLogin'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New login' } 15
    Assert-True (-not (Test-Enabled 'Save')) 'an item with nothing in it is not saved'
    Assert-True (-not (Test-Shown 'CommandEdit')) 'the editor is there in place of the item'
    Set-Typed 'Field0' 'me@example.com'
    Assert-True (-not (Test-Enabled 'Save')) 'an item without a name is not saved'
    Set-Typed 'EditorName' 'Bank'
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Set-Typed 'Field1' 'first password'
    Set-Typed 'Field3' 'https://bank.example'

    Step 'adding an address, a field of its own and a checkbox, and taking one away again'
    Assert-True (-not (Find 'Field4.Remove')) 'there is one address to begin with'
    Invoke-Pressed 'AddWebsite'
    Wait-Until 'a second address' { Find 'Field4.Remove' } 10
    Set-Typed 'Field4' 'https://login.bank.example'
    Select-Chosen 'Field4.Matching' 'Exact'
    Invoke-Pressed 'AddField'
    Wait-Until 'a field of its own' { Find 'Field5.Name' } 10
    Set-Typed 'Field5.Name' 'PIN'
    Set-Typed 'Field5' '1234'
    Assert-True (-not (Find 'Field5.Reveal')) 'a field of text is typed in the open'
    Invoke-Pressed 'Field5.Conceal'
    Wait-Until 'the field hidden as it is typed' { Find 'Field5.Reveal' } 10
    Invoke-Pressed 'AddCheckbox'
    Wait-Until 'a checkbox' { Find 'Field6.Name' } 10
    Set-Typed 'Field6.Name' 'Paperless'
    Invoke-Pressed 'Field6'
    Invoke-Pressed 'AddWebsite'
    Wait-Until 'a third address' { Find 'Field5.Matching' } 10
    Invoke-Pressed 'Field5.Remove'
    Wait-Until 'the third address gone' { -not (Find 'Field5.Matching') } 10
    Assert-Equal (Get-Said 'Field5.Name') 'PIN' 'The field after the one that was taken away'

    Step 'filing it, marking it, and saving it'
    Select-Chosen 'EditorFolder' 'Work'
    Invoke-Pressed 'EditorFavorite'
    Save-Picture 'editor-new'
    Invoke-Pressed 'Save'
    Wait-Until 'the item that was made' { (Get-Said 'DetailName') -eq 'Bank' } 60
    Assert-True (-not (Test-Shown 'Save')) 'the editor has closed'
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Bank, GitHub, Sealed, Wifi' 'The items, with the new one among them'
    Assert-True (Test-Selected 'Items' 'Bank') 'the item that was made is the one selected'
    Assert-Equal (Get-Said 'DetailPlace') "Login $middleDot Work" 'What it is and where it was filed'
    Assert-True (Test-Ticked 'CommandFavorite') 'it is a favourite'
    Assert-Equal (Get-Said 'Field0.Value') 'me@example.com' 'The username'
    Assert-Equal (Get-Said 'Field1.Value') $concealed 'The password'
    Assert-Equal (Get-Said 'Field2.Value') 'https://bank.example' 'The first address'
    Assert-Equal (Get-Said 'Field3.Value') 'https://login.bank.example' 'The second address'
    Assert-Equal (Get-Said 'Field4.Label') 'PIN' 'The field of its own'
    Assert-Equal (Get-Said 'Field4.Value') $concealed 'A field that was said to be hidden'
    Assert-Equal (Get-Said 'Field5.Label') 'Paperless' 'The checkbox'
    Assert-Equal (Get-Said 'Field5.Value') 'Yes' 'What a ticked checkbox says'
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'the password that was typed' { (Get-Said 'Field1.Value') -eq 'first password' } 10

    Step 'having a password made, which the item then had another before'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    Assert-Equal (Get-Said 'EditorName') 'Bank' 'The name to edit'
    Assert-Equal (Get-Said 'Field0') 'me@example.com' 'The username to edit'
    Assert-True (-not (Test-Enabled 'Save')) 'nothing has changed yet'
    Invoke-Pressed 'Field1.Generate'
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Save-Picture 'editor-edit'
    Invoke-Pressed 'Save'
    Wait-Until 'the password it had before' { Find 'Past0.Value' } 60
    Invoke-Pressed 'Field1.Reveal'
    Wait-Until 'the password that was made' { (Get-Said 'Field1.Value') -ne $concealed } 10
    $made = Get-Said 'Field1.Value'
    Assert-True ($made.Length -ge 8 -and $made -ne 'first password') 'a password was made'
    Invoke-Pressed 'Past0.Reveal'
    Wait-Until 'the password it had' { (Get-Said 'Past0.Value') -eq 'first password' } 10

    Step 'giving up an edit, which is asked about when something would be lost'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    Invoke-Pressed 'Cancel'
    Wait-Until 'the item again' { Test-Shown 'CommandEdit' } 10
    Assert-True (-not (Find 'PrimaryButton')) 'nothing was changed, so nothing was asked'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    Set-Typed 'EditorName' 'Bank (renamed)'
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Cancel'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Discard' 'The button that says yes'
    Assert-Equal (Get-Said 'CloseButton') 'Keep editing' 'The button that says no'
    Save-Picture 'discard'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the question to go' { -not (Find 'PrimaryButton') } 10
    Assert-Equal (Get-Said 'EditorName') 'Bank (renamed)' 'What was typed, after a no'
    Invoke-Pressed 'Cancel'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the item as it was' { (Get-Said 'DetailName') -eq 'Bank' } 15

    Step 'telling an item to ask for the master password again'
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'Edit login' } 15
    Invoke-Pressed 'EditorReprompt'
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'the item again' { Test-Shown 'CommandEdit' } 60
    Select-Listed 'Items' 'Wifi'
    Wait-Until 'another item' { (Get-Said 'DetailName') -eq 'Wifi' } 15
    Select-Listed 'Items' 'Bank'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'Bank' } 15
    Invoke-Pressed 'CommandEdit'
    Wait-Until 'the question for the master password' { Find 'AskPassword' } 10
    Set-Typed 'AskPassword' $password
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the editor, which is what was wanted' { (Get-Said 'EditorTitle') -eq 'Edit login' } 60
    Invoke-Pressed 'Cancel'
    Wait-Until 'the item again' { Test-Shown 'CommandEdit' } 10

    Step 'making a note, a card, an identity and an SSH key'
    $edit = [Windows.Automation.ControlType]::Edit
    $choices = [Windows.Automation.ControlType]::ComboBox
    Invoke-Pressed 'NewButton'
    Wait-Until 'the kinds there are to make' { Find 'NewSecureNote' } 10
    Invoke-Pressed 'NewSecureNote'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New secure note' } 15
    Set-Typed 'EditorName' 'Recipe'
    Set-TypedCalled 'Notes' 'Flour, water, salt.'
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'the note' { (Get-Said 'DetailName') -eq 'Recipe' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'Secure note' 'What was made'
    Assert-Equal (Get-Said 'Field0.Value') 'Flour, water, salt.' 'What the note says'

    Invoke-Pressed 'NewButton'
    Wait-Until 'the kinds there are to make' { Find 'NewCard' } 10
    Invoke-Pressed 'NewCard'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New card' } 15
    Set-Typed 'EditorName' 'Visa'
    Set-TypedCalled 'Cardholder name' 'A Holder'
    Select-Chosen (Find-Called 'Brand' $choices) 'Visa'
    Select-Chosen (Find-Called 'Expiry month' $choices) ("03 $enDash " + (Get-Culture).DateTimeFormat.GetMonthName(3))
    Save-Picture 'editor-card'
    Invoke-Pressed 'Save'
    Wait-Until 'the card' { (Get-Said 'DetailName') -eq 'Visa' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'Card' 'What was made'
    Assert-Equal (Get-Said 'Field0.Value') 'A Holder' 'Whose card it is'
    Assert-Equal (Get-Said 'Field1.Value') 'Visa' 'The brand that was chosen'

    Invoke-Pressed 'NewButton'
    Wait-Until 'the kinds there are to make' { Find 'NewIdentity' } 10
    Invoke-Pressed 'NewIdentity'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New identity' } 15
    Set-Typed 'EditorName' 'Me'
    Set-TypedCalled 'First name' 'Ada'
    Set-TypedCalled 'City' 'London'
    Invoke-Pressed 'Save'
    Wait-Until 'the identity' { (Get-Said 'DetailName') -eq 'Me' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'Identity' 'What was made'

    Invoke-Pressed 'NewButton'
    Wait-Until 'the kinds there are to make' { Find 'NewSshKey' } 10
    Invoke-Pressed 'NewSshKey'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New SSH key' } 15
    Set-Typed 'EditorName' 'Deploy key'
    Save-Picture 'editor-ssh-key'
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'the key' { (Get-Said 'DetailName') -eq 'Deploy key' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'SSH key' 'What was made'
    Assert-True ((Get-Said 'Field0.Value') -like 'ssh-ed25519 *') 'the key the core made has a public half to show'
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Bank, Deploy key, GitHub, Me, Recipe, Sealed, Visa, Wifi' 'Everything there is now'

    Step 'making a folder, giving it another name, filing something in it, and deleting it'
    Assert-True (-not (Test-Shown 'FolderButton')) 'nothing is offered for a folder while none is looked in'
    Invoke-Pressed 'NewButton'
    Wait-Until 'what there is to make' { Find 'NewFolder' } 10
    Invoke-Pressed 'NewFolder'
    Wait-Until 'the question for a name' { Find 'FolderName' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Create' 'The button that makes the folder'
    Set-Typed 'FolderName' 'Travel'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the folder among the places' { (Get-Listed 'Places' $aPlace) -contains 'Travel' } 30
    Select-Listed 'Places' 'Travel' $aPlace
    Wait-Until 'the empty folder' { Test-Shown 'NothingListed' } 10
    Assert-True (Test-Shown 'FolderButton') 'a folder that is looked in has its commands'
    Invoke-Pressed 'FolderButton'
    Wait-Until 'what is done with a folder' { Find 'FolderRename' } 10
    Invoke-Pressed 'FolderRename'
    Wait-Until 'the question for a name' { Find 'FolderName' } 10
    Assert-Equal (Get-Said 'FolderName') 'Travel' 'The name the folder has'
    Assert-Equal (Get-Said 'PrimaryButton') 'Rename' 'The button that renames the folder'
    Set-Typed 'FolderName' 'Trips'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the folder under its new name' { (Get-Listed 'Places' $aPlace) -contains 'Trips' } 30
    Assert-True (-not ((Get-Listed 'Places' $aPlace) -contains 'Travel')) 'the old name is gone'
    Wait-Until 'the folder still looked in' { Test-Selected 'Places' 'Trips' $aPlace } 10
    Invoke-Pressed 'NewButton'
    Wait-Until 'what there is to make' { Find 'NewSecureNote' } 10
    Invoke-Pressed 'NewSecureNote'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New secure note' } 15
    Set-Typed 'EditorName' 'Packing list'
    Invoke-Pressed 'Save'
    Wait-Until 'the note' { (Get-Said 'DetailName') -eq 'Packing list' } 60
    Assert-Equal (Get-Said 'DetailPlace') "Secure note $middleDot Trips" 'An item made while a folder is looked in is filed there'
    Save-Picture 'vault-folder'
    Invoke-Pressed 'FolderButton'
    Wait-Until 'what is done with a folder' { Find 'FolderDelete' } 10
    Invoke-Pressed 'FolderDelete'
    Wait-Until 'the question' { Find 'ConfirmBody' } 10
    Assert-True ((Get-Said 'ConfirmBody') -like '*Trips*') 'the question names the folder'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the folder gone' { -not ((Get-Listed 'Places' $aPlace) -contains 'Trips') } 30
    Wait-Until 'everything, in place of the folder' { Test-Selected 'Places' 'All items' $aPlace } 10
    Wait-Until 'what was in the folder, still there' { (Get-Listed 'Items') -contains 'Packing list' } 10

    Step 'sharing a text by Send, copying its link, and deleting it'
    Invoke-Pressed 'NewButton'
    Wait-Until 'what there is to make' { Find 'NewTextSend' } 10
    Invoke-Pressed 'NewTextSend'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New text Send' } 15
    Assert-True (-not (Find 'EditorFolder')) 'a Send is not filed'
    Assert-True (-not (Find 'EditorReprompt')) 'and asks for no master password'
    Set-Typed 'EditorName' 'Door code'
    Set-TypedCalled 'Text' 'The code is 4711.'
    Save-Picture 'editor-send'
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'the Send' { (Get-Said 'DetailName') -eq 'Door code' } 60
    Assert-True (Test-Selected 'Places' 'Sends' $aPlace) 'the list has gone to the Sends'
    Assert-Equal ((Get-Listed 'Items') -join ', ') 'Door code' 'What is shared'
    Assert-Equal (Get-Said 'DetailPlace') 'Text Send' 'What it is'
    Assert-True (-not (Test-Shown 'CommandFavorite')) 'a Send is nobody''s favourite'
    Assert-True (-not (Test-Shown 'CommandTrash')) 'and has no trash to go to'
    Save-Picture 'vault-send'
    Invoke-Pressed 'CommandCopyLink'
    Wait-Until 'the link on the clipboard' { (Get-Copied) -like "$server/#/send/*" } 10
    Invoke-Pressed 'CommandDelete'
    Wait-Until 'the question' { Find 'ConfirmBody' } 10
    Assert-True ((Get-Said 'ConfirmBody') -like '*Door code*') 'the question names the Send'
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'nothing shared' { (Test-Shown 'NothingListed') -and (Get-Said 'NothingListed') -eq 'Nothing shared' } 30

    Step 'sharing a file by Send'
    $shared = Join-Path ([IO.Path]::GetTempPath()) ('nw-shared-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    [IO.File]::WriteAllText($shared, 'what is shared')
    Invoke-Pressed 'NewButton'
    Wait-Until 'what there is to make' { Find 'NewFileSend' } 10
    Invoke-Pressed 'NewFileSend'
    Wait-Until 'the editor' { (Get-Said 'EditorTitle') -eq 'New file Send' } 15
    Set-Typed 'EditorName' 'A file'
    Wait-Until 'the button that chooses the file' { Find-Like 'Field*.Choose' } 10
    Invoke-Pressed (Find-Like 'Field*.Choose')
    Set-FileChosen $shared
    Wait-Until 'something to save' { Test-Enabled 'Save' } 10
    Invoke-Pressed 'Save'
    Wait-Until 'the Send' { (Get-Said 'DetailName') -eq 'A file' } 60
    Assert-Equal (Get-Said 'DetailPlace') 'File Send' 'What it is'
    Invoke-Pressed 'CommandDelete'
    Wait-Until 'the question' { Find 'ConfirmBody' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'nothing shared' { Test-Shown 'NothingListed' } 30
    Remove-Item -LiteralPath $shared -Force -ErrorAction SilentlyContinue
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'everything again' { (Get-Listed 'Items').Count -eq 9 } 10

    Step 'looking at the settings, and changing some'
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Test-Shown 'Setting0' } 10
    Assert-True (-not (Test-Shown 'Items')) 'the settings are there in place of the vault'
    Assert-Equal (Get-Chosen 'Setting0') '1 hour' 'How long the vault stays open, as it is set'
    Assert-Equal (Get-Chosen 'Setting2') "$clearAfter seconds" 'How long a copied secret stays, as it was set'
    Assert-True (Test-Ticked 'Setting13') 'the vault is locked when the PC is left, unless that is turned off'
    Save-Picture 'settings'
    Select-Chosen 'Setting0' '15 minutes'
    Wait-Until 'the change written down' { (Get-WrittenSettings).lock_timeout_secs -eq 900 } 10
    # The page is drawn again when a setting has changed, and is not there to be read while
    # it is: it is waited for, and then says what was chosen.
    Wait-Until 'the settings drawn again, with what was chosen' { (Find 'Setting0') -and (Get-Chosen 'Setting0') -eq '15 minutes' } 10

    Step 'choosing what a generated password is made of'
    Select-Chosen 'Setting6' '32 characters'
    Wait-Until 'a password of that length' { (Get-Said 'GeneratorExample').Length -eq 32 } 10
    Invoke-Pressed 'Setting10'
    Wait-Until 'a password without symbols' { (Get-Said 'GeneratorExample') -match '^[A-Za-z0-9]{32}$' } 10
    $example = Get-Said 'GeneratorExample'
    Invoke-Pressed 'GeneratorAnother'
    Wait-Until 'another password' { (Get-Said 'GeneratorExample') -ne $example } 10
    Assert-True ((Get-Said 'GeneratorExample') -match '^[A-Za-z0-9]{32}$') 'the other is made the same way'
    Invoke-Pressed 'GeneratorCopy'
    Wait-Until 'the password on the clipboard' { (Get-Copied) -eq (Get-Said 'GeneratorExample') } 10

    Step 'turning the icons of websites off, and on again'
    Assert-True (Test-Ticked 'Setting3') 'the icons are shown unless that is turned off'
    Invoke-Pressed 'Setting3'
    Wait-Until 'the change written down' { (Get-WrittenSettings).website_icons -eq $false } 10
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'the vault again' { Test-Shown 'Items' } 10
    Wait-Until 'no icons in the list' { -not (Find 'RowIcon') } 10
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Test-Shown 'Setting3' } 10
    Invoke-Pressed 'Setting3'
    Wait-Until 'the change written down' { (Get-WrittenSettings).website_icons -eq $true } 10

    Step 'turning the SSH agent on'
    Assert-True (-not (Test-Ticked 'Setting4')) 'there is no SSH agent unless it is turned on'
    Assert-True (-not (Find 'SshAddress')) 'and so nothing to point ssh at'
    Invoke-Pressed 'Setting4'
    Wait-Until 'where the agent listens' { Find 'SshAddress' } 15
    $agent = Get-Said 'SshAddress'
    Assert-True ($agent -like '\\.\pipe\*') 'the agent listens on a pipe'
    Assert-Equal (Get-Chosen 'Setting5') 'Every time' 'When the agent asks, unless that is changed'
    Invoke-Pressed 'SshCopyConfig'
    Wait-Until 'the lines for ssh on the clipboard' { (Get-Copied) -like '*IdentityAgent*' } 10
    Save-Picture 'settings-ssh'

    Step 'listing the vault''s keys with ssh-add'
    $env:SSH_AUTH_SOCK = $agent
    $listed = (& ssh-add -l 2>&1 | ForEach-Object { "$_" }) -join "`n"
    Assert-True ($listed -like '*Deploy key*') "ssh-add lists the key in the vault: $listed"

    Step 'being asked before a program signs with a key, and saying no and then yes'
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'the vault again' { Test-Shown 'Items' } 10
    Select-Listed 'Items' 'Deploy key'
    Wait-Until 'the key' { (Get-Said 'DetailName') -eq 'Deploy key' } 15
    $keyFile = Join-Path ([IO.Path]::GetTempPath()) ('nw-key-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.pub')
    $signed = Join-Path ([IO.Path]::GetTempPath()) ('nw-signed-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.txt')
    [IO.File]::WriteAllText($keyFile, (Get-Said 'Field0.Value') + "`n")
    [IO.File]::WriteAllText($signed, 'what is signed')
    $sign = { Start-Process -FilePath 'ssh-keygen' -ArgumentList '-Y', 'sign', '-f', $keyFile, '-n', 'file', $signed -PassThru -WindowStyle Hidden }
    $signing = & $sign
    Wait-Until 'the question about the key' { Find 'SshAskBody' } 30
    Assert-True ((Get-Said 'SshAskBody') -like '*wants to sign something of the kind*file*') "the question says what the key is wanted for: $(Get-Said 'SshAskBody')"
    Assert-Equal (Get-Said 'PrimaryButton') 'Allow' 'The button that says yes'
    Assert-Equal (Get-Said 'CloseButton') 'Deny' 'The button that says no'
    Save-Picture 'ssh-ask'
    Invoke-Pressed 'CloseButton'
    Assert-True ($signing.WaitForExit(20000)) 'the program was answered'
    Assert-True ($signing.ExitCode -ne 0) 'and was refused'
    Assert-True (-not (Test-Path "$signed.sig")) 'nothing was signed'
    $signing = & $sign
    Wait-Until 'the question about the key' { Find 'SshAskBody' } 30
    Invoke-Pressed 'PrimaryButton'
    Assert-True ($signing.WaitForExit(20000)) 'the program was answered'
    Assert-Equal $signing.ExitCode 0 'The exit code of a program that was allowed the key'
    Assert-True (Test-Path "$signed.sig") 'the file was signed'

    Step 'being asked while someone is working in another program, which the question comes in front of'
    Start-OtherProgramInFront
    Assert-True (-not (Test-InFront)) 'the other program is in front'
    Remove-Item -LiteralPath "$signed.sig" -Force -ErrorAction SilentlyContinue
    $signing = & $sign
    Wait-Until 'the question about the key' { Find 'SshAskBody' } 30
    Wait-Until 'the app in front of the other program' { Test-InFront } 10
    Invoke-Pressed 'CloseButton'
    Assert-True ($signing.WaitForExit(20000)) 'the program was answered'
    Assert-True ($signing.ExitCode -ne 0) 'and was refused'
    Stop-OtherProgram

    Step 'having what makes ssh use the key for one server, on the key''s own page'
    Assert-True (Test-Shown 'DetailSshExplains') 'the page of a key says what the two buttons are for'
    Assert-Equal (Get-Said 'DetailSshSave') ('Save public key' + [char]0x2026) 'The button that saves the file'
    Assert-Equal (Get-Said 'DetailSshCopy') 'Copy lines for ~/.ssh/config' 'The button that copies the lines'
    Set-Copied 'something else'
    Invoke-Pressed 'DetailSshCopy'
    Wait-Until 'the lines on the clipboard' { (Get-Copied) -like 'Host example.com*IdentityAgent*IdentityFile ~/.ssh/deploy-key.pub*IdentitiesOnly yes*' } 10
    Save-Picture 'vault-ssh-key'
    # The file those lines name. The dialog suggests the name the lines give the file,
    # and begins in the folder they look in where there is one. The test saves it somewhere
    # else all the same: that folder is the person's own.
    $public = Join-Path ([IO.Path]::GetTempPath()) ('nw-public-' + [Guid]::NewGuid().ToString('N').Substring(0, 8) + '.pub')
    Invoke-Pressed 'DetailSshSave'
    Set-FileChosen $public
    Assert-Equal $script:FileDialog.Suggested 'deploy-key.pub' 'The name the dialog suggests for the file'
    $keys = Join-Path $env:USERPROFILE '.ssh'
    if (Test-Path $keys) {
        Assert-Equal $script:FileDialog.Folder $keys 'The folder the dialog begins in'
    } else {
        Write-Host "  (there is no $keys here, so where the dialog begins was not looked at)"
    }
    Wait-Until 'the public key in its file' { (Test-Path $public) -and (Get-Content $public -Raw) } 20
    Assert-Equal (Get-Content $public -Raw) ((Get-Said 'Field0.Value') + " Deploy key`n") 'What the file holds'
    Assert-True (-not (Get-Reported 'DetailSshProblem')) 'nothing is said to have gone wrong'
    # An item of another kind has no key to set up.
    Select-Listed 'Items' 'GitHub'
    Wait-Until 'a login' { (Get-Said 'DetailName') -eq 'GitHub' } 15
    Assert-True (-not (Find 'DetailSshSave')) 'a login has no key to save'
    Select-Listed 'Items' 'Deploy key'
    Wait-Until 'the key again' { (Get-Said 'DetailName') -eq 'Deploy key' } 15

    Step 'a program that asks for a key while the vault is locked'
    Invoke-Pressed 'AccountButton'
    Wait-Until 'the account''s menu' { Find 'AccountLock' } 10
    Invoke-Pressed 'AccountLock'
    Wait-Until 'the locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Assert-True (-not (Get-Reported 'WaitingBar')) 'nothing waits for the vault yet'
    Remove-Item -LiteralPath "$signed.sig" -Force -ErrorAction SilentlyContinue
    $signing = & $sign
    Wait-Until 'word of what waits' { (Get-Reported 'WaitingBar') -like '*Unlock the vault to be asked*Deploy key*' } 30
    Save-Picture 'unlock-waiting'
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the question about the key' { Find 'SshAskBody' } 60
    Invoke-Pressed 'CloseButton'
    Assert-True ($signing.WaitForExit(20000)) 'the program was answered'
    Assert-True ($signing.ExitCode -ne 0) 'and was refused'
    Remove-Item -LiteralPath $keyFile, $signed -Force -ErrorAction SilentlyContinue
    Wait-Until 'the open vault' { Find 'Items' } 60
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Test-Shown 'Setting13' } 10

    Step 'not being locked out when the PC is left, once that is turned off'
    Invoke-Pressed 'Setting13'
    Wait-Until 'the change written down' { (Get-WrittenSettings).lock_when_away -eq $false } 10
    Send-SessionLocked
    Start-Sleep -Seconds 2
    Assert-True (Test-Shown 'Setting13') 'the vault is still open'
    Invoke-Pressed 'Setting13'
    Wait-Until 'the change written down' { (Get-WrittenSettings).lock_when_away -eq $true } 10
    Select-Listed 'Places' 'All items' $aPlace
    Wait-Until 'the vault again' { Test-Shown 'Items' } 10
    Assert-True (-not (Test-Shown 'Setting0')) 'the settings have made way for it'

    Step 'being locked out when the PC is left'
    Send-SessionLocked
    Wait-Until 'the locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'Items' } 60
    Wait-Until 'the items' { (Get-Listed 'Items').Count -eq 9 } 30

    Step 'locking the vault'
    Invoke-Pressed 'AccountButton'
    Wait-Until 'the account''s menu' { Find 'AccountLock' } 10
    Invoke-Pressed 'AccountLock'
    Wait-Until 'the locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Assert-Equal (Get-Said 'Account') $email 'Whose vault is locked'
    Assert-Equal (Get-Said 'AccountServer') $server 'Where it is kept'
    Assert-True (-not (Test-Shown 'Search')) 'a locked vault is not searched'
    Assert-True (-not (Test-Shown 'AccountButton')) 'a locked vault has no account menu'
    Save-Picture 'unlock'

    Step 'unlocking with a wrong master password, and then the right one'
    Set-Typed 'Password' 'not the master password'
    Invoke-Pressed 'Submit'
    Wait-Until 'the refusal' { Get-Reported 'ProblemBar' } 60
    Assert-Equal (Get-Reported 'ProblemBar') 'That is not the master password.' 'What the refusal says'
    Assert-True (-not (Find 'Items')) 'the vault is still locked'
    Save-Picture 'unlock-refused'
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'Items' } 60
    Wait-Until 'the items' { (Get-Listed 'Items').Count -eq 9 } 30

    Step 'settings that something else wrote into the file, which are reset and said to be'
    # The file is there to be read, and is believed only as the app wrote it with the vault
    # open. Here something else changes it while the vault is locked: that it never locks.
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Test-Shown 'Setting0' } 10
    Assert-Equal (Get-Chosen 'Setting0') '15 minutes' 'How long the vault stays open, as it was set'
    Invoke-Pressed 'AccountButton'
    Wait-Until 'the account''s menu' { Find 'AccountLock' } 10
    Invoke-Pressed 'AccountLock'
    Wait-Until 'the locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    $settingsFile = Join-Path $script:Profile 'settings.json'
    $kept = Get-WrittenSettings
    Assert-Equal $kept.lock_timeout_secs 900 'What the file says of when the vault locks'
    $kept.lock_timeout_secs = 0
    [IO.File]::WriteAllText($settingsFile, ($kept | ConvertTo-Json -Depth 6))
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'word that the settings were reset' { Find 'NoticeBody' } 60
    Assert-True ((Get-Said 'NoticeBody') -like '*changed by another program*back to its default*') "the app says what happened, and what it did: $(Get-Said 'NoticeBody')"
    Assert-Equal (Get-Said 'CloseButton') 'OK' 'The button that says it was read'
    Save-Picture 'settings-reset'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the word to go' { -not (Find 'NoticeBody') } 10
    Assert-True (-not (Test-Path $settingsFile)) 'nothing of the file that was changed is left'
    Wait-Until 'the open vault' { Find 'Items' } 60
    Select-Control 'SettingsItem'
    Wait-Until 'the settings' { Test-Shown 'Setting0' } 10
    Assert-Equal (Get-Chosen 'Setting0') '1 hour' 'How long the vault stays open, once the settings were reset'
    Assert-Equal (Get-Chosen 'Setting2') '90 seconds' 'How long a copied secret stays, likewise'
    # Told once: locked and unlocked again, nothing more is said.
    Invoke-Pressed 'AccountButton'
    Wait-Until 'the account''s menu' { Find 'AccountLock' } 10
    Invoke-Pressed 'AccountLock'
    Wait-Until 'the locked vault' { (Get-Said 'Submit') -eq 'Unlock' } 20
    Set-Typed 'Password' $password
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'Items' } 60
    Start-Sleep -Seconds 1
    Assert-True (-not (Find 'NoticeBody')) 'nothing is said a second time'
    Wait-Until 'the items' { (Get-Listed 'Items').Count -eq 9 } 30

    Step 'being asked before logging out, and saying no'
    Invoke-Pressed 'AccountButton'
    Wait-Until 'the account''s menu' { Find 'AccountLogOut' } 10
    Invoke-Pressed 'AccountLogOut'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Assert-Equal (Get-Said 'PrimaryButton') 'Log out' 'The button that says yes'
    Assert-True ((Get-Said 'ConfirmBody') -like "*$email*") 'the question says whose vault would be removed'
    Save-Picture 'log-out'
    Invoke-Pressed 'CloseButton'
    Wait-Until 'the question to go' { -not (Find 'PrimaryButton') } 10
    Assert-True (Find 'Items') 'the vault is still open'

    Step 'logging out'
    Invoke-Pressed 'AccountButton'
    Wait-Until 'the account''s menu' { Find 'AccountLogOut' } 10
    Invoke-Pressed 'AccountLogOut'
    Wait-Until 'the question' { Find 'PrimaryButton' } 10
    Invoke-Pressed 'PrimaryButton'
    Wait-Until 'the login form' { Test-Shown 'Email' } 30
    Assert-Equal (Get-Said 'Submit') 'Log in' 'The button that sends the form'
    Assert-Equal (Get-Said 'Email') '' 'The address field of a form nobody has filled in'
} $null

# A secret that was copied does not outlive the app. This is the app as it is set up when
# nothing is, in which a secret has a minute and a half on the clipboard: it is not the
# time being up that takes it off here.
Invoke-Test $Platform $Configuration {
    Step 'logging in to an account without a second step'
    Wait-Until 'the login form' { Find 'Submit' }
    Set-Typed 'Server' $server
    Set-Typed 'Email' $env:NW_TEST_PLAIN_EMAIL
    Set-Typed 'Password' $env:NW_TEST_PLAIN_PASSWORD
    if ($isPlain) {
        Wait-Until 'the warning about plain HTTP' { Test-Shown 'AllowUnencrypted' } 10
        Invoke-Pressed 'AllowUnencrypted'
    }
    Invoke-Pressed 'Submit'
    Wait-Until 'the open vault' { Find 'Items' } 60
    Wait-Until 'the items' { ((Get-Listed 'Items') -join ', ') -eq 'Example, GitHub, Wifi' } 30

    Step 'copying a secret, and closing the app while it is on the clipboard'
    Select-Listed 'Items' 'GitHub'
    Wait-Until 'the item' { (Get-Said 'DetailName') -eq 'GitHub' } 15
    Invoke-Pressed 'Field1.Copy'
    Wait-Until 'the password on the clipboard' { (Get-Copied) -eq 'correct horse battery staple' } 10
} $null
if (Get-Copied) {
    Write-Host '::error::A secret that was copied was still on the clipboard after the app had been closed.'
    exit 1
}
Write-Host 'Logging in with a second step, the vault and what is done with an item, locking, unlocking and logging out all work against the server.'
