# Shared helper to ensure Rust (and optionally Clang) are on PATH before running cargo.
# Dot-source this file and call `Use-Rust $true` (for ARM64) or `Use-Rust $false`.
#
# ARM64 builds require clang to assemble ARM64 code in a core dependency. Visual Studio
# ships it via the "C++ Clang tools for Windows" component, but does not add it to PATH.
function Use-Rust([bool]$Clang) {
    # Visual Studio inherits the launch PATH, which may omit ~/.cargo/bin.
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
        # Prefer the host-native Clang binary.
        $own = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'ARM64' } else { 'x64' }
        # Avoid naming this $clang because PowerShell variables are case-insensitive.
        $compiler = $found | Where-Object { $_ -like "*\Llvm\$own\bin\clang.exe" } | Select-Object -First 1
        if (-not $compiler) { $compiler = $found | Select-Object -First 1 }
        if (-not $compiler) {
            throw 'clang was not found, and ARM64 builds require it. Install "C++ Clang tools for Windows" in the Visual Studio Installer and build again.'
        }
        $env:PATH = (Split-Path $compiler) + ";$env:PATH"
    }
}
