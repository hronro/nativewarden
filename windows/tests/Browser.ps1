# The test of the browsers' extension in a browser: Edge, which every Windows has, started
# without a window and on a profile of its own, with the extension in it.
#
# What is tried is the whole way from a page to the vault and back: the extension is called
# at a page with a login form, Edge starts `nw` for it, `nw` asks the agent, and what the
# core gives is put into the page. The page is served from here, and the login for it is
# made in an account on a test server.
#
#   $env:NW_TEST_SERVER = 'http://192.168.64.1:8181'
#   $env:NW_TEST_PLAIN_EMAIL, $env:NW_TEST_PLAIN_PASSWORD   # an account there, as
#       `cargo run --package nw-testkit --example seed` makes one and prints it
#   .\tests\Browser.ps1 -Platform ARM64
#
# Build the app first: `nw` is the one that came with it. The extension is made here, for
# testing, by browser\build.ts, which takes Node, unless -Extension says where one is that
# was made so.
#
# Nothing of the person's own is used. The vault's files are a folder that is made here
# and taken away, and so is Edge's. One thing is not: Edge finds `nw` by a key in the
# person's part of the registry, which is the same key for every profile of Edge. It is
# pointed at this test's `nw` for as long as the test takes, and put back as it was.
#
# The extension's own window, the popup, cannot be opened by a test: a browser opens it
# when its user calls the extension. The same page is opened in a tab instead and told
# which tab to act on, and the copy of the extension that is made for testing is let into
# this machine's own pages without being called there. Everything after that is as it is
# for anybody.
#
# The button the extension can put into a page's fields is tried as well: it is turned on
# on the extension's page of settings, shown by going into a field, and pressed as a mouse
# presses it. What comes of pressing it is the browser opening the popup itself, which is
# then the real one. Turning it on is the one thing that is not as it is for anybody: the
# browser would ask the person whether the extension may be in every page, and nobody is
# there to answer, so the copy for testing asks only for the pages it is let into already.
param(
    [Parameter(Mandatory = $true)][ValidateSet('ARM64', 'x64')][string]$Platform,
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [string]$Extension,
    # More for Edge to be started with. `--disable-blink-features=Focusgroup` has it go
    # through the logins as a browser does that knows nothing of a menu in a page, which
    # is how the popup's own way of doing that is tried.
    [string[]]$BrowserArguments = @(),
    # Where to write a picture of the page with the extension's button in its field, for
    # someone to look at: how it looks is not something this can tell.
    [string]$Picture
)
$ErrorActionPreference = 'Stop'

foreach ($name in 'NW_TEST_SERVER', 'NW_TEST_PLAIN_EMAIL', 'NW_TEST_PLAIN_PASSWORD') {
    if (-not (Get-Item "env:$name" -ErrorAction SilentlyContinue)) {
        Write-Host "::error::$name is not set. See the top of this script."
        exit 1
    }
}

# The id a browser works out for the extension from the key in its manifest, which is the
# one `nw` answers.
$extensionId = 'nmpblgficjcbknpbmeepfeicceocbkcj'
$hostKey = 'HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\app.nativewarden'
# Where Edge looks next, where it finds nothing under its own name: what Chromium and
# Chrome are told. A machine whose user has the app answer browsers has these.
$otherKeys = @(
    'HKCU:\Software\Chromium\NativeMessagingHosts\app.nativewarden',
    'HKCU:\Software\Google\Chrome\NativeMessagingHosts\app.nativewarden'
)

$script:Step = 'starting'
function Step([string]$Name) {
    $script:Step = $Name
    Write-Host "- $Name"
}
function Assert-Equal($Actual, $Expected, [string]$What) {
    if ("$Actual" -ne "$Expected") { throw "$What is '$Actual', and should be '$Expected'." }
}
function Assert-True($Condition, [string]$What) {
    if (-not $Condition) { throw "Not so: $What." }
}
function Wait-Until([string]$What, [scriptblock]$Is, [int]$Seconds = 30) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $Is) { return }
        Start-Sleep -Milliseconds 200
    }
    throw "Waited $Seconds s for $What, and it did not come."
}

# Runs `nw` on the test's own files, and gives what it printed. With -Input, that is what
# it reads.
function Invoke-Nw([string[]]$Arguments, [string]$Typed = $null, [switch]$MayFail) {
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $script:Nw
    $start.Arguments = (@('--no-prompt') + $Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.CreateNoWindow = $true
    $start.EnvironmentVariables['NW_DATA_DIR'] = $script:Profile
    $process = [Diagnostics.Process]::Start($start)
    if ($null -ne $Typed) { $process.StandardInput.WriteLine($Typed) }
    $process.StandardInput.Close()
    $said = $process.StandardOutput.ReadToEnd()
    $wrong = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0 -and -not $MayFail) {
        throw "nw $($Arguments -join ' ') ended with $($process.ExitCode): $wrong"
    }
    $said
}

# How long the browser is given to answer one thing, in thousandths of a second.
$answersWithin = 20000

# Waits for something the browser was asked, and gives what came of it. Nothing here waits
# for ever: a browser that has gone, or a page that has closed, never answers.
function Wait-Asked($Task, [string]$What) {
    try {
        $answered = $Task.Wait($answersWithin)
    } catch {
        # What went wrong is inside what says that something did.
        $why = $_.Exception
        while ($why.InnerException) { $why = $why.InnerException }
        throw "$What failed: $($why.Message)"
    }
    if (-not $answered) { throw "The browser did not answer within $($answersWithin / 1000) s: $What." }
    $Task.Result
}

# One message to a page of the browser's, and its answer: what the browser's own tools
# speak with it, over a socket.
$script:Asked = 0
function Send-Page($Socket, [string]$Method, [hashtable]$With = @{}) {
    $script:Asked++
    $id = $script:Asked
    $text = @{ id = $id; method = $Method; params = $With } | ConvertTo-Json -Depth 8 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    $none = [Threading.CancellationToken]::None
    $kind = [Net.WebSockets.WebSocketMessageType]::Text
    [void](Wait-Asked $Socket.SendAsync((New-Object 'ArraySegment[byte]' (, $bytes)), $kind, $true, $none) "sending $Method")
    $buffer = New-Object byte[] 65536
    while ($true) {
        $whole = New-Object IO.MemoryStream
        do {
            $got = Wait-Asked $Socket.ReceiveAsync((New-Object 'ArraySegment[byte]' (, $buffer)), $none) "the answer to $Method"
            if ($got.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { throw "The page closed before it answered $Method." }
            $whole.Write($buffer, 0, $got.Count)
        } until ($got.EndOfMessage)
        $answer = [Text.Encoding]::UTF8.GetString($whole.ToArray()) | ConvertFrom-Json
        # What the page says by itself in between is not the answer.
        if ($answer.id -eq $id) {
            if ($answer.error) { throw "$Method was refused: $($answer.error.message)" }
            return $answer.result
        }
    }
}
function Connect-Page([string]$Address) {
    $socket = New-Object Net.WebSockets.ClientWebSocket
    [void](Wait-Asked $socket.ConnectAsync([Uri]$Address, [Threading.CancellationToken]::None) "connecting to $Address")
    $socket
}
# Works something out in a page, and gives what came of it. A promise is waited for. With
# -AsThePerson it counts as something the person at the browser did, which a browser
# wants before it changes what an extension may do.
function Get-InPage($Socket, [string]$Script, [switch]$AsThePerson) {
    $got = Send-Page $Socket 'Runtime.evaluate' @{ expression = $Script; awaitPromise = $true; returnByValue = $true; userGesture = [bool]$AsThePerson }
    if ($got.exceptionDetails) { throw "The page could not work out '$Script': $($got.exceptionDetails.text) $($got.exceptionDetails.exception.description)" }
    $got.result.value
}
# Where something in a page is, and how large: left, top, width, height. Nothing for what
# is not there.
function Get-Box($Socket, [string]$Find) {
    $box = Get-InPage $Socket "(() => { const one = $Find; if (!one) return null; const box = one.getBoundingClientRect(); return [box.left, box.top, box.width, box.height]; })()"
    if ($null -eq $box) { return $null }
    , @($box | ForEach-Object { [double]$_ })
}
# Presses the mouse at a place in a page, as the person at the browser does.
function Press-At($Socket, [double]$X, [double]$Y) {
    [void](Send-Page $Socket 'Input.dispatchMouseEvent' @{ type = 'mouseMoved'; x = $X; y = $Y; button = 'none' })
    foreach ($kind in 'mousePressed', 'mouseReleased') {
        [void](Send-Page $Socket 'Input.dispatchMouseEvent' @{ type = $kind; x = $X; y = $Y; button = 'left'; clickCount = 1 })
    }
}
function Press-In($Socket, [string]$Find) {
    $box = Get-Box $Socket $Find
    if ($null -eq $box) { throw "There is no $Find to press." }
    Press-At $Socket ($box[0] + $box[2] / 2) ($box[1] + $box[3] / 2)
}
# Asks the browser's tools something over HTTP, as they are asked which pages there are.
function Get-FromTools([string]$What, [string]$Method = 'GET') {
    $request = [Net.WebRequest]::Create("http://127.0.0.1:$($script:ToolsPort)/json/$What")
    $request.Method = $Method
    $request.Timeout = $answersWithin
    $request.Proxy = $null
    $response = $request.GetResponse()
    try {
        (New-Object IO.StreamReader ($response.GetResponseStream())).ReadToEnd() | ConvertFrom-Json
    } finally { $response.Close() }
}
# The pages the browser has, one after the other: what reads the answer gives the list as
# one thing, and what looks through it wants them singly.
function Get-Targets {
    $all = Get-FromTools 'list'
    foreach ($one in $all) { $one }
}
# Opens an address in a new tab and gives the socket to it.
function Open-Tab([string]$Address) {
    $made = Get-FromTools "new?$([Uri]::EscapeDataString($Address))" 'PUT'
    Connect-Page $made.webSocketDebuggerUrl
}
# The extension's own page, opened for a tab, and what it shows once it has asked: the
# logins it lists, or what it says.
function Open-Extension([int]$Tab) {
    $popup = Open-Tab "chrome-extension://$extensionId/popup.html?tab=$Tab"
    Wait-Until 'the extension to say or list something' {
        # The page may not be there yet at all.
        (Get-InPage $popup 'document.querySelectorAll("#logins button").length > 0 || (document.getElementById("said")?.textContent ?? "") !== ""')
    } 30
    $popup
}
function Get-Listed($Popup) {
    @(Get-InPage $Popup 'Array.from(document.querySelectorAll("#logins button")).map((it) => it.querySelector(".name").textContent + " / " + it.querySelector(".username").textContent)')
}
function Get-Said($Popup) { Get-InPage $Popup 'document.getElementById("said").textContent' }
function Test-OffersToOpen($Popup) { -not (Get-InPage $Popup 'document.getElementById("open").hidden') }

$repository = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$script:App = Join-Path $repository "windows\$Platform\$Configuration\NativeWarden\NativeWarden.exe"
$script:Nw = Join-Path $repository "windows\$Platform\$Configuration\NativeWarden\bin\nw.exe"
if (-not (Test-Path $script:Nw)) {
    Write-Host "::error::$($script:Nw) is not there. Build the app first."
    exit 1
}
$edge = @(
    (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
    (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe')
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) {
    Write-Host '::error::Edge was not found on this machine.'
    exit 1
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) ("nw-browser-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $scratch | Out-Null
$script:Profile = Join-Path $scratch 'profile'
New-Item -ItemType Directory -Force $script:Profile | Out-Null

$keyBefore = $null
$hadKey = Test-Path $hostKey
if ($hadKey) { $keyBefore = (Get-Item $hostKey).GetValue('') }
# What the others said, for the one step that takes them away and puts them back.
$othersBefore = @{}
foreach ($key in $otherKeys) { if (Test-Path $key) { $othersBefore[$key] = (Get-Item $key).GetValue('') } }
function Restore-OtherKeys {
    foreach ($key in $script:othersBefore.Keys) {
        if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
        Set-Item -Path $key -Value $script:othersBefore[$key]
    }
}
$browser = $null
$started = $null
$server = $null
$serving = $null
$failure = $null
try {
    Step 'making the extension as a test has it'
    if (-not $Extension) {
        if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Node was not found, which makes the extension. Or say where an extension made for testing is, with -Extension' }
        $sources = Join-Path $repository 'browser'
        if (-not (Test-Path (Join-Path $sources 'node_modules\typescript'))) {
            Push-Location $sources
            try { & npm ci --no-audit --no-fund | Out-Null } finally { Pop-Location }
            if ($LASTEXITCODE -ne 0) { throw "npm ci in browser\ ended with $LASTEXITCODE" }
        }
        & node (Join-Path $sources 'build.ts') --testing --out (Join-Path $scratch 'extension') | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "browser\build.ts ended with $LASTEXITCODE" }
        $Extension = Join-Path $scratch 'extension\chromium'
    }
    Assert-True (Test-Path (Join-Path $Extension 'manifest.json')) "there is an extension at $Extension"

    Step 'serving a page with a login form'
    # Answers every request with the one page, until it is told to stop. It says what it
    # is called by a name and an id each, and counts what it is told was typed, as a page
    # does that keeps what its fields hold somewhere of its own.
    $page = @'
<!doctype html>
<html><head><meta charset="utf-8"><title>A login</title></head>
<body>
  <input type="search" name="q" id="search" placeholder="Search">
  <form action="/login" method="post">
    <input type="hidden" name="token" value="abc">
    <input type="text" name="login" id="login" autocomplete="username">
    <input type="password" name="password" id="password" autocomplete="current-password">
    <input type="text" name="unseen" id="unseen" style="display: none">
    <button type="submit">Log in</button>
  </form>
  <form action="/other" method="post" style="margin-top: 30px">
    <span style="position: relative; display: inline-block">
      <input type="password" name="other" id="other" style="width: 220px">
      <button type="button" id="eye" style="position: absolute; right: 3px; top: 2px; width: 22px; height: 17px; padding: 0">o</button>
    </span>
  </form>
  <script>
    window.heard = [];
    document.addEventListener("input", (event) => window.heard.push(event.target.id + ":input"));
    document.addEventListener("change", (event) => window.heard.push(event.target.id + ":change"));
  </script>
</body></html>
'@
    $server = New-Object Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
    $server.Start()
    $pagePort = $server.LocalEndpoint.Port
    $serving = [PowerShell]::Create()
    [void]$serving.AddScript({
        param($server, $page)
        $body = [Text.Encoding]::UTF8.GetBytes($page)
        $head = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/html; charset=utf-8`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
        while ($true) {
            try { $client = $server.AcceptTcpClient() } catch { return }
            try {
                $stream = $client.GetStream()
                # A browser opens connections ahead of needing them, and says nothing on
                # some. Those are not waited on for long: the next one may be the page.
                $stream.ReadTimeout = 300
                $asked = New-Object byte[] 8192
                [void]$stream.Read($asked, 0, $asked.Length)
                $stream.Write($head, 0, $head.Length)
                $stream.Write($body, 0, $body.Length)
                $stream.Flush()
            } catch {} finally { $client.Close() }
        }
    }).AddArgument($server).AddArgument($page)
    [void]$serving.BeginInvoke()
    $pageAddress = "http://127.0.0.1:$pagePort/login"

    Step 'logging in, and making a login for that page'
    Invoke-Nw @('login', '--server', $env:NW_TEST_SERVER, '--email', $env:NW_TEST_PLAIN_EMAIL, '--password-stdin', '--allow-unencrypted') $env:NW_TEST_PLAIN_PASSWORD | Out-Null
    Invoke-Nw @('add', 'Browser test', '--username', 'somebody@example.com', '--password-stdin', '--uri', $pageAddress) 'a password, for the page' | Out-Null
    # One for another site, which is not to be offered here.
    Invoke-Nw @('add', 'Elsewhere', '--username', 'elsewhere', '--password-stdin', '--uri', 'https://elsewhere.example/') 'not for this page' | Out-Null
    # And one for this page that asks for the master password again.
    Invoke-Nw @('add', 'Guarded here', '--username', 'guarded', '--password-stdin', '--ask-again', '--uri', $pageAddress) 'guarded' | Out-Null
    # The same page is served under this machine's other name, which is another site as
    # logins go, and has one login and no more.
    $onlyAddress = "http://localhost:$pagePort/login"
    Invoke-Nw @('add', 'Only here', '--username', 'only@example.com', '--password-stdin', '--uri', $onlyAddress) 'the only password' | Out-Null

    Step 'telling Edge where nw is, for as long as this takes'
    $told = Join-Path $scratch 'app.nativewarden.json'
    [IO.File]::WriteAllText($told, (Invoke-Nw @('browser', 'manifest')), (New-Object Text.UTF8Encoding $false))
    Assert-Equal ((Get-Content $told -Raw | ConvertFrom-Json).path) $script:Nw 'The program Edge is told of'
    New-Item -Path $hostKey -Force | Out-Null
    Set-Item -Path $hostKey -Value $told

    Step 'starting Edge without a window, with the extension in it'
    $env:NW_DATA_DIR = $script:Profile
    $edgeFiles = Join-Path $scratch 'edge'
    $browser = Start-Process -FilePath $edge -PassThru -ArgumentList (@(
        '--headless=new', "--user-data-dir=`"$edgeFiles`"", '--remote-debugging-port=0',
        # Its tools answer whoever asks from this machine, whatever page it says it is.
        '--remote-allow-origins=*',
        "--load-extension=`"$Extension`"", '--disable-features=DisableLoadExtensionCommandLineSwitch',
        '--no-first-run', '--no-default-browser-check', '--disable-gpu', '--disable-sync') + $BrowserArguments + @($pageAddress))
    Remove-Item env:NW_DATA_DIR
    # Edge writes down which port its tools answer at.
    $portFile = Join-Path $edgeFiles 'DevToolsActivePort'
    Wait-Until 'Edge to say where its tools answer' { Test-Path $portFile } 60
    $script:ToolsPort = [int](Get-Content $portFile -TotalCount 1)
    Wait-Until 'the page to be open' { @(Get-Targets | Where-Object { $_.type -eq 'page' -and $_.url -eq $pageAddress }).Count -eq 1 } 60
    $pageTarget = Get-Targets | Where-Object { $_.type -eq 'page' -and $_.url -eq $pageAddress } | Select-Object -First 1
    $inPage = Connect-Page $pageTarget.webSocketDebuggerUrl
    Wait-Until 'the page to have loaded' { (Get-InPage $inPage 'document.readyState') -eq 'complete' } 60

    Step 'finding which tab the page is, as the extension knows tabs'
    $own = Open-Tab "chrome-extension://$extensionId/popup.html"
    Wait-Until 'the extension to be there' { (Get-InPage $own 'typeof chrome !== "undefined" && !!chrome.tabs') } 30
    # A tab has an address, as the extension is told it, once its page has come.
    $tab = 0
    Wait-Until 'the extension to see the tab the page is in' {
        $script:Found = Get-InPage $own "chrome.tabs.query({}).then((tabs) => (tabs.find((tab) => tab.url === '$pageAddress') || {}).id || 0)"
        [int]$script:Found -gt 0
    } 30
    $tab = [int]$script:Found
    [void](Send-Page $own 'Page.close')

    Step 'calling the extension while browsers are not answered'
    $popup = Open-Extension $tab
    Assert-True ((Get-Said $popup) -like '*turned off in NativeWarden*') "it says that it is turned off: $(Get-Said $popup)"
    Assert-Equal (Get-Listed $popup).Count 0 'How many logins are listed while it is off'
    Assert-True (Test-OffersToOpen $popup) 'it offers to open the app, where the setting is'
    [void](Send-Page $popup 'Page.close')

    Step 'having browsers answered, which tells no browser of a test''s files'
    $stands = Invoke-Nw @('browser', 'on')
    Assert-True ($stands -like '*answered*') "nw says browsers are answered: $stands"
    $stands = Invoke-Nw @('browser', '--json') | ConvertFrom-Json
    Assert-Equal $stands.enabled $true 'Whether browsers are answered'
    Assert-Equal $stands.reachable $false 'Whether a test''s files are ones a browser is told of'
    Assert-Equal @($stands.told).Count 0 'How many browsers were told of a test''s files'
    Assert-Equal ((Get-Item $hostKey).GetValue('')) $told 'What Edge is told, which is still what this test told it'

    Step 'calling the extension at the page, which lists the logins for it and no others'
    $popup = Open-Extension $tab
    $listed = Get-Listed $popup
    Assert-Equal ($listed -join '; ') 'Browser test / somebody@example.com; Guarded here / Asks for the master password again' 'The logins that are listed'
    Assert-True ((Get-InPage $popup 'document.getElementById("heading").textContent') -like "*127.0.0.1:$pagePort*") 'it says which site the logins are for'
    Assert-True ((Get-InPage $popup 'document.activeElement === document.querySelector("#logins button")')) 'the first login is where the keyboard is'
    Assert-Equal (Get-InPage $popup 'document.documentElement.lang') 'en' 'The language the popup says its words are in'
    Assert-True ((Get-InPage $popup 'document.querySelector("main").contains(document.getElementById("logins")) && document.title !== ""')) 'the popup has a title, and what it shows is its main part'

    Step 'going through the logins with the keyboard, as through a menu'
    # The keys are pressed as a keyboard presses them, and the browser does with them what
    # it does: it is the browser that moves from one login to the next, where it knows how.
    function Send-Key([string]$Key, [int]$Code) {
        foreach ($kind in 'keyDown', 'keyUp') {
            [void](Send-Page $popup 'Input.dispatchKeyEvent' @{ type = $kind; key = $Key; code = $Key; windowsVirtualKeyCode = $Code; nativeVirtualKeyCode = $Code })
        }
    }
    $at = { [int](Get-InPage $popup 'Array.from(document.querySelectorAll("#logins button")).indexOf(document.activeElement)') }
    Write-Host ("  the browser makes it a menu by itself: " + (Get-InPage $popup '"focusGroup" in HTMLElement.prototype'))
    Send-Key 'ArrowDown' 40
    Assert-Equal (& $at) 1 'Which login the keyboard is at after the arrow down'
    Send-Key 'ArrowDown' 40
    Assert-Equal (& $at) 0 'Which login it is at after another, which goes round to the first'
    Send-Key 'End' 35
    Assert-Equal (& $at) 1 'Which login it is at after End'
    Send-Key 'ArrowUp' 38
    Assert-Equal (& $at) 0 'Which login it is at after the arrow up'
    Send-Key 'ArrowUp' 38
    Assert-Equal (& $at) 1 'Which login it is at after another, which goes round to the last'
    Send-Key 'Home' 36
    Assert-Equal (& $at) 0 'Which login it is at after Home'
    # Where the browser does not make it a menu by itself, the popup says that it is one.
    Assert-True ((Get-InPage $popup '(() => { const menu = document.getElementById("logins"); return menu.hasAttribute("focusgroup") && ("focusGroup" in HTMLElement.prototype || menu.getAttribute("role") === "menu"); })()')) 'the logins are a menu, by the browser or by the popup'

    Step 'choosing the one that asks for the master password again, which a browser is not given'
    [void](Get-InPage $popup 'document.querySelectorAll("#logins button")[1].click()')
    Wait-Until 'the extension to say why not' { (Get-Said $popup) -ne '' } 20
    Assert-True ((Get-Said $popup) -like '*master password again*') "it says why: $(Get-Said $popup)"
    Assert-Equal (Get-Listed $popup).Count 2 'How many logins are still listed'
    Assert-Equal (Get-InPage $inPage 'document.getElementById("password").value') '' 'What the page''s password field holds'

    Step 'choosing the login, which is put into the page'
    [void](Get-InPage $popup 'document.querySelectorAll("#logins button")[0].click()')
    Wait-Until 'the password to be in the page' { (Get-InPage $inPage 'document.getElementById("password").value') -ne '' } 20
    Assert-Equal (Get-InPage $inPage 'document.getElementById("login").value') 'somebody@example.com' 'What the field for the username holds'
    Assert-Equal (Get-InPage $inPage 'document.getElementById("password").value') 'a password, for the page' 'What the field for the password holds'
    Assert-Equal (Get-InPage $inPage 'document.getElementById("search").value') '' 'What the field for searching holds'
    Assert-Equal (Get-InPage $inPage 'document.getElementById("unseen").value') '' 'What the field that cannot be seen holds'
    Assert-Equal (Get-InPage $inPage 'window.heard.join(" ")') 'login:input login:change password:input password:change' 'What the page heard was typed'
    Assert-Equal (Get-InPage $inPage 'document.activeElement.id') 'password' 'Where the cursor is left'
    # The extension's own page closes once it has filled in, as its popup does.
    Wait-Until 'the extension''s page to close' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'looking through the whole vault for a login that is not among those for the page'
    $popup = Open-Extension $tab
    Assert-Equal (Get-InPage $popup 'document.querySelector("label[for=search]").textContent') 'Search all logins' 'What the field that looks through the vault is called'
    # Typed as a keyboard types it, into the field.
    function Search-For([string]$Text) {
        [void](Get-InPage $popup 'document.getElementById("search").focus(); document.getElementById("search").select()')
        if ($Text -eq '') { [void](Send-Page $popup 'Input.dispatchKeyEvent' @{ type = 'keyDown'; key = 'Backspace'; code = 'Backspace'; windowsVirtualKeyCode = 8; nativeVirtualKeyCode = 8 }) }
        else { [void](Send-Page $popup 'Input.insertText' @{ text = $Text }) }
    }
    Search-For 'no such login anywhere'
    Wait-Until 'the extension to say that nothing matches' { (Get-Said $popup) -like '*no login that matches*' } 20
    Assert-Equal (Get-Listed $popup).Count 0 'How many logins are listed for what matches nothing'
    Search-For 'elsew'
    Wait-Until 'the login for another site to be found' { ((Get-Listed $popup) -join '; ') -eq 'Elsewhere / elsewhere' } 20
    Assert-True ((Get-InPage $popup 'document.getElementById("heading").textContent') -like '*found for*elsew*') 'it says that these were looked for, and by what'
    Assert-Equal (Get-Said $popup) '' 'What it says beside a list of what was found'
    # With nothing looked for any more, it lists the logins for the page again.
    Search-For ''
    Wait-Until 'the logins for the page to be listed again' { (Get-Listed $popup).Count -eq 2 } 20
    Search-For 'elsew'
    Wait-Until 'the login for another site to be found again' { ((Get-Listed $popup) -join '; ') -eq 'Elsewhere / elsewhere' } 20

    Step 'choosing a login that is for another site, which asks before it is filled in here'
    $asks = { [bool](Get-InPage $popup 'document.getElementById("elsewhere").open') }
    [void](Get-InPage $popup 'document.querySelector("#logins button").click()')
    Wait-Until 'the question' { & $asks } 20
    Assert-True ((Get-InPage $popup 'document.getElementById("elsewhere-title").textContent') -like "*Not saved for 127.0.0.1:$pagePort*") 'it says which site the login is not saved for'
    Assert-True ((Get-InPage $popup 'document.getElementById("elsewhere-said").textContent') -like '*Elsewhere*another site*') 'it says which login, and that it is for another site'
    Assert-Equal (Get-InPage $popup 'document.activeElement.id') 'elsewhere-back' 'Which button the keyboard starts at'
    # The key that presses the button the keyboard is at leaves things as they are.
    [void](Send-Page $popup 'Input.dispatchKeyEvent' @{ type = 'keyDown'; key = 'Enter'; code = 'Enter'; windowsVirtualKeyCode = 13; nativeVirtualKeyCode = 13; text = "`r" })
    [void](Send-Page $popup 'Input.dispatchKeyEvent' @{ type = 'keyUp'; key = 'Enter'; code = 'Enter'; windowsVirtualKeyCode = 13; nativeVirtualKeyCode = 13 })
    Wait-Until 'the question to go' { -not (& $asks) } 20
    Start-Sleep -Milliseconds 500
    Assert-Equal (Get-InPage $inPage 'document.getElementById("password").value') 'a password, for the page' 'What the page''s password field holds after the question was answered with no'
    Assert-Equal ((Get-Listed $popup) -join '; ') 'Elsewhere / elsewhere' 'What is still listed'
    # Asked again, and answered with yes.
    [void](Get-InPage $popup 'document.querySelector("#logins button").click()')
    Wait-Until 'the question again' { & $asks } 20
    [void](Get-InPage $popup 'document.getElementById("elsewhere-fill").click()')
    Wait-Until 'the other login to be in the page' { (Get-InPage $inPage 'document.getElementById("password").value') -eq 'not for this page' } 20
    Assert-Equal (Get-InPage $inPage 'document.getElementById("login").value') 'elsewhere' 'What the field for the username holds'
    Wait-Until 'the extension''s page to close' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'calling it at a page that has one login, which is filled in at once'
    $inOnly = Open-Tab $onlyAddress
    Wait-Until 'the second page to have loaded' { (Get-InPage $inOnly 'document.readyState') -eq 'complete' } 60
    $own = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'the extension to see the tab the second page is in' {
        $script:Found = Get-InPage $own "chrome.tabs.query({}).then((tabs) => (tabs.find((tab) => tab.url === '$onlyAddress') || {}).id || 0)"
        [int]$script:Found -gt 0
    } 30
    $onlyTab = [int]$script:Found
    [void](Send-Page $own 'Page.close')
    # Called there, it lists nothing: the one login is in the page, and its own page has gone.
    [void](Open-Tab "chrome-extension://$extensionId/popup.html?tab=$onlyTab")
    Wait-Until 'the one login to be in the page' { (Get-InPage $inOnly 'document.getElementById("password").value') -eq 'the only password' } 30
    Assert-Equal (Get-InPage $inOnly 'document.getElementById("login").value') 'only@example.com' 'What the field for the username holds, with nothing chosen'
    Wait-Until 'the extension''s page to close' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'calling it there again, which lists that login, and has another looked for and filled in'
    $popup = Open-Extension $onlyTab
    Assert-Equal ((Get-Listed $popup) -join '; ') 'Only here / only@example.com' 'What is listed when it is called there a second time'
    Assert-True ((Get-InPage $popup '!document.getElementById("looking").hidden')) 'the field that looks for another is there'
    Search-For 'browser test'
    Wait-Until 'the other login to be found' { ((Get-Listed $popup) -join '; ') -eq 'Browser test / somebody@example.com' } 20
    [void](Get-InPage $popup 'document.querySelector("#logins button").click()')
    Wait-Until 'the question, since it is saved for another site' { [bool](Get-InPage $popup 'document.getElementById("elsewhere").open') } 20
    [void](Get-InPage $popup 'document.getElementById("elsewhere-fill").click()')
    Wait-Until 'the other login to be in the page in place of the first' { (Get-InPage $inOnly 'document.getElementById("password").value') -eq 'a password, for the page' } 20
    Assert-Equal (Get-InPage $inOnly 'document.getElementById("login").value') 'somebody@example.com' 'What the field for the username holds now'
    Wait-Until 'the extension''s page to close' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20

    Step 'having a login always chosen, as the settings can say, which fills nothing in at once'
    Invoke-Nw @('settings', 'set', 'browser_fills_at_once', 'false') | Out-Null
    [void](Send-Page $inOnly 'Page.reload')
    Wait-Until 'the second page to have loaded again' { (Get-InPage $inOnly '(document.readyState === "complete") && document.getElementById("password") !== null && document.getElementById("password").value === ""') } 60
    $popup = Open-Extension $onlyTab
    Assert-Equal ((Get-Listed $popup) -join '; ') 'Only here / only@example.com' 'What is listed where a login is always chosen'
    Assert-Equal (Get-InPage $inOnly 'document.getElementById("password").value') '' 'What the page''s password field holds with nothing chosen'
    [void](Send-Page $popup 'Page.close')
    $options = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'the page of settings to say that a login is always chosen' { (Get-InPage $options '(document.getElementById("at-once-said")?.textContent ?? "")') -like 'A login is always chosen*' } 20
    [void](Send-Page $options 'Page.close')
    Invoke-Nw @('settings', 'set', 'browser_fills_at_once', 'true') | Out-Null
    [void](Send-Page $inOnly 'Page.close')

    Step 'turning on the button in a page''s fields, on the extension''s page of settings'
    # What the extension puts into a page for it, seen from the page: something above
    # the page, and closed to it.
    $button = 'document.querySelector("html > div[popover]")'
    $inField = Open-Tab $onlyAddress
    Wait-Until 'the page to have loaded' { (Get-InPage $inField 'document.readyState') -eq 'complete' } 60
    # It is the page in front, and the keyboard is the page's, as with someone at it.
    [void](Send-Page $inField 'Page.bringToFront')
    [void](Send-Page $inField 'Emulation.setFocusEmulationEnabled' @{ enabled = $true })
    $options = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'the page of settings to offer the button' { [bool](Get-InPage $options '(document.getElementById("field-label")?.textContent ?? "") !== "" && !document.getElementById("field-on").disabled') } 20
    Assert-True (-not (Get-InPage $options 'document.getElementById("field-on").checked')) 'the button is off until it is asked for'
    Assert-Equal ([int](Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.length)')) 0 'How many scripts the browser puts into pages before that'
    # And so the extension is in no page: going into a field shows nothing.
    [void](Send-Page $inField 'Page.bringToFront')
    Press-In $inField 'document.getElementById("password")'
    Start-Sleep -Seconds 1
    Assert-True ($null -eq (Get-Box $inField $button)) 'nothing of the extension''s is in a page before the button is asked for'
    [void](Get-InPage $options 'document.getElementById("field-on").click()' -AsThePerson)
    Wait-Until 'the browser to have the button''s script, for this machine''s pages and no others' {
        (Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.map((one) => one.id + " " + one.matches.join(" ") + " " + !!one.allFrames).join("; "))') -eq 'field http://127.0.0.1/* http://localhost/* false'
    } 20
    Wait-Until 'the page of settings to say it is on' { [bool](Get-InPage $options 'document.getElementById("field-on").checked && !document.getElementById("field-on").disabled') } 20
    Assert-True ((Get-InPage $options 'document.getElementById("field-what").textContent') -like '*every page*asks you first*') 'it says what the button costs: the browser letting the extension into every page'

    Step 'going into an empty login field, which shows the button there'
    # The page was open already, and has the button without being loaded again. The
    # keyboard is in its field for the password, which is empty.
    [void](Send-Page $inField 'Page.bringToFront')
    Press-In $inField 'document.getElementById("password")'
    Wait-Until 'the button to be shown in the field for the password' { $null -ne (Get-Box $inField $button) } 20
    $field = Get-Box $inField 'document.getElementById("password")'
    $shown = Get-Box $inField $button
    Write-Host "  the field is at $($field -join ', '), the button at $($shown -join ', ')"
    Assert-True (($shown[0] -gt $field[0] + $field[2] / 2) -and ($shown[0] + $shown[2] -le $field[0] + $field[2]) -and ($shown[1] -ge $field[1]) -and ($shown[1] + $shown[3] -le $field[1] + $field[3])) 'the button is inside the field, at its end'
    Assert-True ([bool](Get-InPage $inField "$button.matches(':popover-open')")) 'it is drawn above the page'
    Assert-True ([bool](Get-InPage $inField "$button.shadowRoot === null && $button.childElementCount === 0")) 'what is inside it is closed to the page'
    Assert-Equal (Get-InPage $inField 'document.activeElement.id') 'password' 'Where the keyboard is while the button is shown'
    if ($Picture) {
        $taken = Send-Page $inField 'Page.captureScreenshot' @{ format = 'png'; clip = @{ x = 0; y = 0; width = 420; height = 90; scale = 3 } }
        [IO.File]::WriteAllBytes($Picture, [Convert]::FromBase64String($taken.data))
    }
    # Someone who types the password themselves has no button over what they type.
    [void](Send-Page $inField 'Input.insertText' @{ text = 'x' })
    Wait-Until 'the button to go once something is typed' { $null -eq (Get-Box $inField $button) } 20
    [void](Get-InPage $inField '(() => { const field = document.getElementById("password"); field.value = ""; field.dispatchEvent(new Event("input", { bubbles: true })); })()')
    Wait-Until 'the button to be back in the emptied field' { $null -ne (Get-Box $inField $button) } 20
    # A field that no login is typed into has none, and the one for the username has.
    Press-In $inField 'document.getElementById("search")'
    Wait-Until 'the button to go from a field for searching' { $null -eq (Get-Box $inField $button) } 20
    Assert-Equal (Get-InPage $inField 'document.activeElement.id') 'search' 'Where the keyboard is then'
    Press-In $inField 'document.getElementById("login")'
    Wait-Until 'the button to be shown in the field for the username' { $null -ne (Get-Box $inField $button) } 20
    # A page may have something of its own at the end of a field, as the button that shows
    # a password often is. It is left to be pressed: the extension's goes beside it.
    Press-In $inField 'document.getElementById("other")'
    Wait-Until 'the button to be shown in the field that has a button of the page''s own' { (Get-InPage $inField 'document.activeElement.id') -eq 'other' -and $null -ne (Get-Box $inField $button) } 20
    $field = Get-Box $inField 'document.getElementById("other")'
    $theirs = Get-Box $inField 'document.getElementById("eye")'
    $shown = Get-Box $inField $button
    Write-Host "  the field is at $($field -join ', '), the page's own button at $($theirs -join ', '), the extension's at $($shown -join ', ')"
    Assert-True (($shown[0] + $shown[2] -le $theirs[0]) -and ($shown[0] -ge $field[0]) -and ($shown[1] -ge $field[1]) -and ($shown[1] + $shown[3] -le $field[1] + $field[3])) 'the button is beside the page''s own, inside the field, and not over it'
    Press-In $inField 'document.getElementById("login")'
    Wait-Until 'the button to be back in the field for the username' { (Get-InPage $inField 'document.activeElement.id') -eq 'login' -and $null -ne (Get-Box $inField $button) } 20
    # A press that a page's script makes up is not the person's, and opens nothing.
    [void](Get-InPage $inField "$button.click()")
    Start-Sleep -Seconds 1
    Assert-Equal @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count 0 'How many popups a press made up by the page opens'

    Step 'pressing the button, which has the browser open the extension, with the login listed and nothing filled in at once'
    Press-In $inField $button
    Wait-Until 'the browser to open the extension''s popup' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html?*" }).Count -eq 1 } 20
    $opened = Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html?*" } | Select-Object -First 1
    Assert-Equal $opened.url "chrome-extension://$extensionId/popup.html?from=field" 'The address the popup is opened at for the button in a page'
    $popup = Connect-Page $opened.webSocketDebuggerUrl
    Wait-Until 'the popup to list something' { [bool](Get-InPage $popup 'document.querySelectorAll("#logins button").length > 0 || (document.getElementById("said")?.textContent ?? "") !== ""') } 30
    # At this page the browser's own button fills the one login in at once. Not this.
    Assert-Equal ((Get-Listed $popup) -join '; ') 'Only here / only@example.com' 'What the popup lists when it was the button in the page that had it opened'
    Assert-Equal (Get-InPage $inField 'document.getElementById("password").value + document.getElementById("login").value') '' 'What the page''s fields hold with nothing chosen'
    [void](Get-InPage $popup 'document.querySelector("#logins button").click()')
    Wait-Until 'the chosen login to be in the page' { (Get-InPage $inField 'document.getElementById("password").value') -eq 'the only password' } 20
    Assert-Equal (Get-InPage $inField 'document.getElementById("login").value') 'only@example.com' 'What the field for the username holds'
    Wait-Until 'the popup to close' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20
    # The popup is the usual one again, for the browser's own button.
    Assert-True ((Get-InPage $options 'chrome.action.getPopup({})') -eq "chrome-extension://$extensionId/popup.html") 'the popup that the browser''s own button opens is the usual one again'

    Step 'turning the button off again, which takes it out of the pages it is in'
    [void](Get-InPage $options 'document.getElementById("field-on").click()' -AsThePerson)
    Wait-Until 'the browser to have no script for pages' { [int](Get-InPage $options 'chrome.scripting.getRegisteredContentScripts().then((all) => all.length)') -eq 0 } 20
    Wait-Until 'the page of settings to say it is off' { -not (Get-InPage $options 'document.getElementById("field-on").checked') } 20
    [void](Send-Page $options 'Page.close')
    [void](Send-Page $inField 'Page.bringToFront')
    [void](Get-InPage $inField '(() => { const field = document.getElementById("password"); field.value = ""; field.dispatchEvent(new Event("input", { bubbles: true })); })()')
    Press-In $inField 'document.getElementById("search")'
    Press-In $inField 'document.getElementById("password")'
    Start-Sleep -Seconds 1
    Assert-Equal (Get-InPage $inField 'document.activeElement.id') 'password' 'Where the keyboard is'
    Assert-True ($null -eq (Get-Box $inField $button)) 'the button is gone from a page that was open when it was turned off'
    [void](Send-Page $inField 'Page.close')

    Step 'looking at the extension''s page of settings, which says how its shortcut stands'
    $options = Open-Tab "chrome-extension://$extensionId/options.html"
    Wait-Until 'the page of settings to say how the shortcut stands' { (Get-InPage $options '(document.getElementById("shortcut-said")?.textContent ?? "")') -ne '' } 20
    $stands = Get-InPage $options 'document.getElementById("shortcut-said").textContent'
    Write-Host "  it says: $stands"
    Assert-True ($stands -like 'The extension is called with *' -or $stands -like 'No keys call the extension*') "it says which keys call the extension, or that none do: $stands"
    Assert-True ((Get-InPage $options 'document.getElementById("shortcut-change").textContent') -like 'Change the shortcut*') 'there is a button that leads to the browser''s own page of shortcuts'
    Wait-Until 'the page of settings to say how logins are filled in' { (Get-InPage $options '(document.getElementById("at-once-said")?.textContent ?? "")') -like 'Where a page has only one login*' } 20
    Assert-True ((Get-InPage $options 'document.getElementById("at-once-where").textContent') -like '*NativeWarden app*') 'it says where that is changed'
    [void](Send-Page $options 'Page.close')

    Step 'calling it with the vault locked, which gives nothing'
    Invoke-Nw @('lock') | Out-Null
    $popup = Open-Extension $tab
    Assert-True ((Get-Said $popup) -like '*NativeWarden is locked*') "it says the vault is locked: $(Get-Said $popup)"
    Assert-Equal (Get-Listed $popup).Count 0 'How many logins are listed while the vault is locked'
    Assert-True (Test-OffersToOpen $popup) 'it offers to open the app'
    Assert-True (-not (Get-InPage $popup '!document.getElementById("looking").hidden')) 'there is nothing to look through while the vault is locked'
    [void](Send-Page $popup 'Page.close')

    Step 'calling it in a browser that was not told where NativeWarden is'
    # Edge is told nothing under its own name, nor under the names it looks at next.
    Remove-Item -Path $hostKey
    foreach ($key in $otherKeys) { Remove-Item -Path $key -ErrorAction SilentlyContinue }
    try {
        $popup = Open-Extension $tab
        Assert-True ((Get-Said $popup) -like '*cannot find NativeWarden*within a minute*') "it says so, and what to do: $(Get-Said $popup)"
        Assert-True (-not (Test-OffersToOpen $popup)) 'it does not offer to open an app it cannot reach'
        [void](Send-Page $popup 'Page.close')
    } finally {
        Restore-OtherKeys
    }
    New-Item -Path $hostKey -Force | Out-Null
    Set-Item -Path $hostKey -Value $told
    $popup = Open-Extension $tab
    Assert-True (Test-OffersToOpen $popup) 'told again, it offers to open the app'

    Step 'having it open the app, which is the one nw came with, and stays when the browser lets go of nw'
    $appsBefore = @(Get-Process NativeWarden -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    [void](Get-InPage $popup 'document.getElementById("open").click()')
    Wait-Until 'the app to be started' { @(Get-Process NativeWarden -ErrorAction SilentlyContinue | Where-Object { $appsBefore -notcontains $_.Id }).Count -ge 1 } 30
    $started = Get-Process NativeWarden | Where-Object { $appsBefore -notcontains $_.Id } | Select-Object -First 1
    Assert-Equal $started.Path $script:App 'The app that was started'
    # The extension's page goes once the app was asked for, as its popup does. The browser
    # has let go of nw by then, and the app is none of the browser's to end with it.
    Wait-Until 'the extension''s page to close' { @(Get-Targets | Where-Object { $_.url -like "chrome-extension://$extensionId/popup.html*" }).Count -eq 0 } 20
    Start-Sleep -Seconds 3
    Assert-True (-not $started.HasExited) 'the app is still running after the browser let go of nw'
} catch {
    $failure = "While $($script:Step): $($_.Exception.Message)"
    Write-Host "::error::$failure"
} finally {
    # Each thing that is put back or taken away is done by itself: one that goes wrong is
    # not to keep the rest from being done, least of all what the person's own browsers
    # are told.
    $tidying = @(
        {
            if ($browser -and -not $browser.HasExited) {
                # Edge is ended with everything it started, the copies of itself above all.
                & taskkill.exe /PID $browser.Id /T /F 2>&1 | Out-Null
            }
        },
        {
            Get-CimInstance Win32_Process -Filter "Name = 'msedge.exe'" -ErrorAction SilentlyContinue |
                Where-Object { $_.CommandLine -like "*$scratch*" } |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        },
        # What serves the page ends when what it listens on is closed. It is not waited for.
        { if ($server) { $server.Stop() } },
        { if ($serving) { [void]$serving.BeginStop($null, $null) } },
        {
            # The app that the extension had opened is told to end, as its user would end it.
            if ($started -and -not $started.HasExited) {
                $env:NW_DATA_DIR = $script:Profile
                try { & $script:App --quit | Out-Null } finally { Remove-Item env:NW_DATA_DIR }
                [void]$started.WaitForExit(15000)
            }
        },
        {
            # What Edge is told is put back as it was.
            if ($hadKey) {
                if (-not (Test-Path $hostKey)) { New-Item -Path $hostKey -Force | Out-Null }
                Set-Item -Path $hostKey -Value $keyBefore
            } else { Remove-Item -Path $hostKey -ErrorAction SilentlyContinue }
        },
        # And so is what the others are told, should the step that takes that away have
        # been cut short.
        { Restore-OtherKeys },
        { Invoke-Nw @('agent', 'stop') -MayFail | Out-Null },
        {
            for ($tries = 0; $tries -lt 20 -and (Test-Path $scratch); $tries++) {
                try { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop } catch { Start-Sleep -Milliseconds 300 }
            }
        }
    )
    foreach ($one in $tidying) {
        try { & $one } catch { Write-Host "::warning::While tidying up: $($_.Exception.Message)" }
    }
}
if ($failure) { exit 1 }
Write-Host 'The extension, called at a page in Edge, lists the logins for the page and no others, puts the one that is chosen into the page, gives nothing while browsers are not answered or the vault is locked, and opens the app when asked.'
