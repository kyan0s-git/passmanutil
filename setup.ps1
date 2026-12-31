# Builds passmanutil from this folder, installs it, and removes everything the build needed.
#   powershell -ExecutionPolicy Bypass -File setup.ps1          install or update
#   powershell -ExecutionPolicy Bypass -File setup.ps1 -Keep    the same, but keep the build files
#
# Downloads and build files all go into target\. They are deleted only after the installed
# program has opened a test vault. If anything fails they stay, so a second try is quick.
# Rust is used if you have it. If not, a temporary copy is downloaded and deleted with the rest.
param([switch]$Keep)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue' # the progress bar makes downloads many times slower

function Die($why) { Write-Host "`nNot installed: $why" -ForegroundColor Red; exit 1 }
function Step($what) { Write-Host "`n== $what" }
trap { Die $_ }

if ($env:OS -ne 'Windows_NT') { Die 'this script is for Windows. On Mac and Linux use: sh setup.sh' }
Set-Location -LiteralPath $PSScriptRoot
if (-not (Test-Path 'src\vaultfile.rs')) { Die 'run this from the passmanutil source folder' }
function CargoValue($name) { foreach ($l in Get-Content Cargo.toml) { if ($l -match "^$name = `"(.*)`"") { return $Matches[1] } } }
$version = CargoValue 'version'
$oldest = [version](CargoValue 'rust-version')
$target = Join-Path $PSScriptRoot 'target'
$work = Join-Path $target 'setup'
$dir = Join-Path $env:LOCALAPPDATA 'Programs\passmanutil'
$exe = Join-Path $dir 'passmanutil.exe'
New-Item -ItemType Directory -Force $work, $dir | Out-Null

# --- Rust ---------------------------------------------------------------------------------
function NewEnough($cargo) {
  try { $v = & $cargo --version } catch { return $false }
  return ("$v" -match '^cargo (\d+\.\d+)') -and ([version]$Matches[1] -ge $oldest)
}
$found = Get-Command cargo -ErrorAction SilentlyContinue
$cargo = if ($found) { $found.Source } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
$env:CARGO_HOME = Join-Path $work 'cargo' # downloaded libraries; your own .cargo is not touched
$own = NewEnough $cargo

if (-not ($own -and ("$(& $cargo -vV)" -match 'host: \S*-gnu'))) {
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  $part = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'ARM64' } else { 'x86.x64' }
  $vs = if (Test-Path $vswhere) { & $vswhere -products * -requires "Microsoft.VisualStudio.Component.VC.Tools.$part" -property installationPath }
  if (-not $vs) {
    Die ("Microsoft's C++ build tools are missing. Install them, then run this again:`n" +
      '  winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"')
  }
}
if ($own) {
  Step "Using your Rust ($(& $cargo --version))"
} else {
  Step 'Downloading a temporary copy of Rust'
  $env:RUSTUP_HOME = Join-Path $work 'rustup'
  $env:RUSTUP_TOOLCHAIN = 'stable'
  $cargo = Join-Path $env:CARGO_HOME 'bin\cargo.exe'
  if (-not (NewEnough $cargo)) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $cpu = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
    $init = Join-Path $work 'rustup-init.exe'
    Invoke-WebRequest -UseBasicParsing "https://static.rust-lang.org/rustup/dist/$cpu-pc-windows-msvc/rustup-init.exe" -OutFile $init
    $env:RUSTUP_INIT_SKIP_PATH_CHECK = 'yes'
    & $init -y -q --no-modify-path --profile minimal --default-toolchain stable | Out-Null
    if ($LASTEXITCODE) { Die 'Rust could not be set up' }
  }
  $env:PATH = (Join-Path $env:CARGO_HOME 'bin') + ';' + $env:PATH
}

# --- Build and test -----------------------------------------------------------------------
Step "Building version $version (a few minutes)"
& $cargo build --release --locked --target-dir $target
if ($LASTEXITCODE) { Die 'the build failed. The build files are kept in target\, so trying again is quick' }

function Works($program) { # right version, and it can create and read a vault
  if ("$(& $program --version)" -ne "passmanutil $version") { return $false }
  $vault = Join-Path $work 'check.pmv'
  Get-ChildItem -LiteralPath $work -Filter 'check.pmv*' | Remove-Item -Force
  'only-for-this-test' | & $program init --allow-weak --password-stdin -v $vault | Out-Null
  if ($LASTEXITCODE) { return $false }
  'only-for-this-test' | & $program list --password-stdin -v $vault | Out-Null
  return $LASTEXITCODE -eq 0
}
Step 'Testing it'
$built = Join-Path $target 'release\passmanutil.exe'
if (-not (Works $built)) { Die 'the new program did not pass its test. An older version, if any, is unchanged' }

# --- Install and clean up -----------------------------------------------------------------
try { Copy-Item -LiteralPath $built $exe -Force }
catch { Die "$exe could not be replaced. If passmanutil is open, close it and run this again (it will be quick)" }
if (-not (Works $exe)) { Die "the installed copy at $exe did not pass its test" }
if ($Keep) {
  Step 'Keeping the build files in target\'
} else {
  Step 'Removing the build files and downloads'
  $size = (Get-ChildItem -LiteralPath target -Recurse -Force -File | Measure-Object Length -Sum).Sum
  try {
    Remove-Item -LiteralPath target -Recurse -Force
    Write-Host ('Freed {0:N1} GB' -f ($size / 1GB))
  } catch { Write-Host "Some build files are still in use. You can delete this folder yourself: $(Join-Path $PSScriptRoot 'target')" }
}
if (Test-Path -LiteralPath .git -PathType Container) { git rev-parse HEAD | Set-Content -LiteralPath .git\setup-installed -Encoding Ascii }

# Add the folder to your PATH, leaving the entries that are there exactly as they are.
$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
$path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
$added = ($path -split ';') -notcontains $dir
if ($added) {
  $key.SetValue('Path', (($path.TrimEnd(';'), $dir) -ne '' -join ';'), 'ExpandString')
  [Environment]::SetEnvironmentVariable('SETUP_PATH_CHANGED', $null, 'User') # tells Windows that it changed
}

Write-Host "`npassmanutil $version is installed. To open it, run: passmanutil"
if ($added) { Write-Host '(Open a new terminal window first.)' }
exit 0
