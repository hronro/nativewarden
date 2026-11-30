# What the scripts here share for running cargo. Read in with a dot, it gives `Use-Rust`,
# which puts what cargo needs on the PATH, and throws, with a sentence that says what to
# install, where something is not to be had.
#
# With $Clang it looks for clang as well, which a build for ARM64 takes: one of the core's
# dependencies assembles its ARM64 code with it. Visual Studio has it, as "C++ Clang tools
# for Windows", and does not put it on the PATH.
function Use-Rust([bool]$Clang) {
    # Visual Studio builds with the PATH it was started with, and cargo lives in the user's
    # home directory.
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        $ofTheUser = Join-Path $env:USERPROFILE '.cargo\bin'
        if (-not (Test-Path (Join-Path $ofTheUser 'cargo.exe'))) {
            throw 'cargo was not found. Install Rust from https://rustup.rs and build again.'
        }
        $env:PATH = "$ofTheUser;$env:PATH"
    }

    if ($Clang -and -not (Get-Command clang -ErrorAction SilentlyContinue)) {
        $found = @()
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (Test-Path $vswhere) {
            $found = @(& $vswhere -latest -products * -find 'VC\Tools\Llvm\**\clang.exe')
        }
        # The one made for the machine this runs on, if there is one.
        $own = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'ARM64' } else { 'x64' }
        # Not called $clang: names here do not tell capitals apart, and that is the parameter.
        $compiler = $found | Where-Object { $_ -like "*\Llvm\$own\bin\clang.exe" } | Select-Object -First 1
        if (-not $compiler) { $compiler = $found | Select-Object -First 1 }
        if (-not $compiler) {
            throw 'clang was not found, and the core needs it to build for ARM64. Add "C++ Clang tools for Windows" in the Visual Studio Installer and build again.'
        }
        $env:PATH = (Split-Path $compiler) + ";$env:PATH"
    }
}
