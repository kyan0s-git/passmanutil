#!/bin/sh
# Builds passmanutil from this folder, installs it, and removes everything the build needed.
#   sh setup.sh          install or update
#   sh setup.sh --keep   the same, but keep the build files (faster next time)
#
# Downloads and build files all go into target/. They are deleted only after the installed
# program has opened a test vault. If anything fails they stay, so a second try is quick.
# Rust is used if you have it. If not, a temporary copy is downloaded and deleted with the rest.
set -eu

keep=
case ${1-} in
  '') ;;
  --keep) keep=1 ;;
  -h | --help) sed -n '2,8s/^# \{0,1\}//p' "$0"; exit 0 ;;
  *) echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
esac

die() { printf '\nNot installed: %s\n' "$1" >&2; exit 1; }
step() { printf '\n== %s\n' "$1"; }

cd "$(dirname "$0")"
root=$(pwd -P)
cargo_value() { sed -n "s/^$1 = \"\(.*\)\"/\1/p" Cargo.toml 2>/dev/null | head -n 1; }
[ -f src/vaultfile.rs ] || die "run this from the passmanutil source folder"
version=$(cargo_value version)
oldest=$(cargo_value rust-version)
work=$root/target/setup
bin=$HOME/.local/bin
case $(uname -s) in
  Darwin) xcode-select -p >/dev/null 2>&1 || die "Apple's command line tools are missing. Run: xcode-select --install" ;;
  Linux) command -v cc >/dev/null || die "a C compiler is missing. Debian/Ubuntu: sudo apt install build-essential. Fedora: sudo dnf install gcc. Arch: sudo pacman -S base-devel" ;;
  *) die "this script is for Mac and Linux. On Windows use setup.ps1" ;;
esac
exe=$bin/passmanutil

# Never replace a different program that happens to have the same name.
[ ! -e "$exe" ] || case $("$exe" --version </dev/null 2>/dev/null) in
  'passmanutil '*) ;;
  *) die "$exe is something else, or a broken copy. Move it away first" ;;
esac

# --- Rust ---------------------------------------------------------------------------------
mkdir -p "$work"
new_enough() { # cargo program
  v=$("$1" --version 2>/dev/null | sed -n 's/^cargo \([0-9]*\)\.\([0-9]*\).*/\1 \2/p')
  [ -n "$v" ] && [ "${v% *}" -eq "${oldest%%.*}" ] && [ "${v#* }" -ge "${oldest#*.}" ]
}
cargo=$(command -v cargo || echo "$HOME/.cargo/bin/cargo")
export CARGO_HOME="$work/cargo" # downloaded libraries; your own ~/.cargo is not touched
if new_enough "$cargo"; then
  step "Using your Rust ($("$cargo" --version))"
else
  step "Downloading a temporary copy of Rust"
  export RUSTUP_HOME="$work/rustup" RUSTUP_TOOLCHAIN=stable
  cargo=$CARGO_HOME/bin/cargo
  if ! new_enough "$cargo"; then
    get=https://static.rust-lang.org/rustup/rustup-init.sh
    if command -v curl >/dev/null; then curl --proto '=https' --tlsv1.2 -fsSL "$get" -o "$work/rustup-init.sh"
    else wget -q "$get" -O "$work/rustup-init.sh"; fi || die "Rust could not be downloaded"
    RUSTUP_INIT_SKIP_PATH_CHECK=yes sh "$work/rustup-init.sh" -y -q --no-modify-path \
      --profile minimal --default-toolchain stable >/dev/null || die "Rust could not be set up"
  fi
  PATH=$CARGO_HOME/bin:$PATH
fi

# --- Build and test -----------------------------------------------------------------------
step "Building version $version (a few minutes)"
"$cargo" build --release --locked --target-dir target ||
  die "the build failed. The build files are kept in target/, so trying again is quick"

works() { # program: right version, and it can create and read a vault
  [ "$("$1" --version)" = "passmanutil $version" ] || return 1
  rm -f "$work"/check.pmv*
  echo only-for-this-test | "$1" init --allow-weak --password-stdin -v "$work/check.pmv" >/dev/null &&
    echo only-for-this-test | "$1" list --password-stdin -v "$work/check.pmv" >/dev/null
}
step "Testing it"
works target/release/passmanutil || die "the new program did not pass its test. An older version, if any, is unchanged"

# --- Install and clean up -----------------------------------------------------------------
mkdir -p "$bin"
cp target/release/passmanutil "$exe.new"
mv -f "$exe.new" "$exe" # also works while the old version is running
works "$exe" || die "the installed copy at $exe did not pass its test"
if [ -n "$keep" ]; then
  step "Keeping the build files in target/"
else
  step "Removing the build files and downloads"
  size=$(du -sh target | cut -f1)
  rm -rf target
  echo "Freed $size"
fi
{ git rev-parse HEAD >.git/setup-installed; } 2>/dev/null || :

printf '\npassmanutil %s is installed. To open it, run: passmanutil\n' "$version"
other=$(command -v passmanutil || :)
[ -z "$other" ] || [ "$other" = "$exe" ] || echo "(An older copy in $other comes first in your PATH. You can delete it.)"
case :$PATH: in
  *":$bin:"*) ;;
  *) echo "(The command needs $bin in your PATH.)" ;;
esac
