<#
.SYNOPSIS
  Fetch the latest passmanutil source and build a release binary (Windows).

.DESCRIPTION
  Clones (or fast-forward updates) the passmanutil repository, runs the test
  suite, builds passmanutil.exe in release mode and copies it to .\bin.

.PARAMETER Repo
  Git repository URL (default: $env:PASSMANUTIL_REPO or the GitHub repo).
.PARAMETER Branch
  Branch or tag to build (default: the repository's default branch).
.PARAMETER Dir
  Where to clone/update the source (default: .\passmanutil-src, or this
  checkout when the script is run from inside it).
.PARAMETER Out
  Directory to copy passmanutil.exe to (default: .\bin).
.PARAMETER SkipTests
  Do not run the test suite.
.PARAMETER Install
  Also `cargo install` the binary into %USERPROFILE%\.cargo\bin.
.PARAMETER InstallRust
  If Rust is missing, download and run the official rustup-init.exe.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\build.ps1
.EXAMPLE
  .\build.ps1 -Branch main -Install
#>
[CmdletBinding()]
param(
    [string]$Repo = $(if ($env:PASSMANUTIL_REPO) { $env:PASSMANUTIL_REPO } else { 'https://github.com/kyan0s-git/passmanutil.git' }),
    [string]$Branch = '',
    [string]$Dir = '',
    [string]$Out = (Join-Path (Get-Location) 'bin'),
    [switch]$SkipTests,
    [switch]$Install,
    [switch]$InstallRust
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Info([string]$m) { Write-Host "==> $m" -ForegroundColor Cyan }
function Die([string]$m) { Write-Host "error: $m" -ForegroundColor Red; exit 1 }

# Run a native command and stop on a non-zero exit code.
function Invoke-Native {
    param([string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { Die "'$Exe $($Arguments -join ' ')' failed with exit code $LASTEXITCODE" }
}

# --- prerequisites ----------------------------------------------------------
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Die 'git is not installed. Install it from https://git-scm.com/download/win (or: winget install Git.Git)'
}

$cargoHome = Join-Path $env:USERPROFILE '.cargo\bin'
if (-not (Get-Command cargo -ErrorAction SilentlyContinue) -and (Test-Path (Join-Path $cargoHome 'cargo.exe'))) {
    $env:Path = "$cargoHome;$env:Path"
}
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    if ($InstallRust) {
        Info 'Installing Rust via rustup (https://rustup.rs)'
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $arch = if ([Environment]::Is64BitOperatingSystem) { 'x86_64' } else { 'i686' }
        if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $arch = 'aarch64' }
        $init = Join-Path $env:TEMP 'rustup-init.exe'
        Invoke-WebRequest -UseBasicParsing -Uri "https://static.rust-lang.org/rustup/dist/$arch-pc-windows-msvc/rustup-init.exe" -OutFile $init
        Invoke-Native $init @('-y', '--profile', 'minimal')
        Remove-Item $init -Force -ErrorAction SilentlyContinue
        $env:Path = "$cargoHome;$env:Path"
    } else {
        Die 'Rust (cargo) is not installed. Install it from https://rustup.rs or re-run with -InstallRust. (The MSVC toolchain needs the "Desktop development with C++" Build Tools.)'
    }
}
Info "Using $(cargo --version)"

# --- locate or fetch the source --------------------------------------------
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Dir) {
    $manifest = Join-Path $scriptDir 'Cargo.toml'
    $isCheckout = (Test-Path $manifest) -and (Select-String -Path $manifest -Pattern '^name = "passmanutil"' -Quiet) -and (Test-Path (Join-Path $scriptDir '.git'))
    $Dir = if ($isCheckout) { $scriptDir } else { Join-Path (Get-Location) 'passmanutil-src' }
}

if (Test-Path (Join-Path $Dir '.git')) {
    Info "Updating existing checkout in $Dir"
    $dirty = & git -C $Dir status --porcelain --untracked-files=no
    if ($LASTEXITCODE -ne 0) { Die "git status failed in $Dir" }
    if ($dirty) { Die "$Dir has uncommitted changes; commit or stash them first (nothing was changed)" }
    Invoke-Native git @('-C', $Dir, 'fetch', '--prune', '--tags', 'origin')
    if ($Branch) { Invoke-Native git @('-C', $Dir, 'checkout', $Branch) }
    & git -C $Dir symbolic-ref -q HEAD *> $null
    if ($LASTEXITCODE -eq 0) { Invoke-Native git @('-C', $Dir, 'pull', '--ff-only') }
} elseif (Test-Path $Dir) {
    Die "$Dir exists but is not a git checkout; choose another -Dir"
} else {
    Info "Cloning $Repo into $Dir"
    if ($Branch) { Invoke-Native git @('clone', '--branch', $Branch, $Repo, $Dir) }
    else { Invoke-Native git @('clone', $Repo, $Dir) }
}
$commit = & git -C $Dir rev-parse --short HEAD
Info "Building commit $commit"

# --- build ------------------------------------------------------------------
Push-Location $Dir
try {
    $locked = @()
    if (Test-Path 'Cargo.lock') { $locked = @('--locked') }
    if (-not $SkipTests) {
        Info 'Running tests'
        Invoke-Native cargo (@('test', '--release') + $locked)
    }
    Info 'Building release binary'
    Invoke-Native cargo (@('build', '--release') + $locked)

    $bin = Join-Path $Dir 'target\release\passmanutil.exe'
    if (-not (Test-Path $bin)) { Die "build finished but $bin was not found" }
    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    Copy-Item -Force $bin (Join-Path $Out 'passmanutil.exe')
    Info "Binary: $(Join-Path $Out 'passmanutil.exe')"

    if ($Install) {
        Info 'Installing into %USERPROFILE%\.cargo\bin'
        Invoke-Native cargo (@('install', '--path', '.', '--force') + $locked)
    }
} finally {
    Pop-Location
}

& (Join-Path $Out 'passmanutil.exe') --version
Info "Done. Try: $(Join-Path $Out 'passmanutil.exe') --help"
