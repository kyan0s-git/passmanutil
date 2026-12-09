#!/usr/bin/env bash
# Fetch the latest passmanutil source and build a release binary (Linux / macOS).
#
# Usage: ./build.sh [options]
#   -r, --repo URL      Git repository (default: $PASSMANUTIL_REPO or the GitHub repo)
#   -b, --branch NAME   Branch or tag to build (default: the repository's default branch)
#   -d, --dir PATH      Where to clone/update the source (default: ./passmanutil-src,
#                       or this checkout when the script is run from inside it)
#   -o, --out PATH      Directory to copy the finished binary to (default: ./bin)
#       --skip-tests    Do not run the test suite before building
#       --install       Also `cargo install` the binary into ~/.cargo/bin
#       --install-rust  If Rust is missing, install it with the official rustup installer
#   -h, --help          Show this help
set -euo pipefail

REPO="${PASSMANUTIL_REPO:-https://github.com/kyan0s-git/passmanutil.git}"
BRANCH=""
DIR=""
OUT="$(pwd)/bin"
RUN_TESTS=1
INSTALL=0
INSTALL_RUST=0

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
info() { printf '==> %s\n' "$*"; }

while [ $# -gt 0 ]; do
  case "$1" in
    -r|--repo) [ $# -ge 2 ] || die "$1 needs a value"; REPO="$2"; shift 2 ;;
    -b|--branch) [ $# -ge 2 ] || die "$1 needs a value"; BRANCH="$2"; shift 2 ;;
    -d|--dir) [ $# -ge 2 ] || die "$1 needs a value"; DIR="$2"; shift 2 ;;
    -o|--out) [ $# -ge 2 ] || die "$1 needs a value"; OUT="$2"; shift 2 ;;
    --skip-tests) RUN_TESTS=0; shift ;;
    --install) INSTALL=1; shift ;;
    --install-rust) INSTALL_RUST=1; shift ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done

# --- prerequisites ---------------------------------------------------------
command -v git >/dev/null 2>&1 || die "git is not installed (install it from your package manager or https://git-scm.com)"

if ! command -v cargo >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi
if ! command -v cargo >/dev/null 2>&1; then
  if [ "$INSTALL_RUST" -eq 1 ]; then
    command -v curl >/dev/null 2>&1 || die "curl is required to install Rust"
    info "Installing Rust via rustup (https://rustup.rs)"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    export PATH="$HOME/.cargo/bin:$PATH"
  else
    die "Rust (cargo) is not installed. Install it from https://rustup.rs or re-run with --install-rust"
  fi
fi
info "Using $(cargo --version)"

# --- locate or fetch the source ------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -z "$DIR" ]; then
  if [ -f "$SCRIPT_DIR/Cargo.toml" ] && grep -q '^name = "passmanutil"' "$SCRIPT_DIR/Cargo.toml" \
     && git -C "$SCRIPT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    DIR="$SCRIPT_DIR"
  else
    DIR="$(pwd)/passmanutil-src"
  fi
fi

if [ -d "$DIR/.git" ]; then
  info "Updating existing checkout in $DIR"
  if [ -n "$(git -C "$DIR" status --porcelain --untracked-files=no)" ]; then
    die "$DIR has uncommitted changes; commit or stash them first (nothing was changed)"
  fi
  git -C "$DIR" fetch --prune --tags origin
  if [ -n "$BRANCH" ]; then
    git -C "$DIR" checkout "$BRANCH"
  fi
  if git -C "$DIR" symbolic-ref -q HEAD >/dev/null; then
    git -C "$DIR" pull --ff-only
  fi
elif [ -e "$DIR" ]; then
  die "$DIR exists but is not a git checkout; choose another --dir"
else
  info "Cloning $REPO into $DIR"
  if [ -n "$BRANCH" ]; then
    git clone --branch "$BRANCH" "$REPO" "$DIR"
  else
    git clone "$REPO" "$DIR"
  fi
fi
info "Building commit $(git -C "$DIR" rev-parse --short HEAD) ($(git -C "$DIR" log -1 --format=%cd --date=short))"

# --- build ------------------------------------------------------------------
cd "$DIR"
LOCKED=""
[ -f Cargo.lock ] && LOCKED="--locked"
if [ "$RUN_TESTS" -eq 1 ]; then
  info "Running tests"
  cargo test --release $LOCKED
fi
info "Building release binary"
cargo build --release $LOCKED

BIN="target/release/passmanutil"
[ -x "$BIN" ] || die "build finished but $BIN was not found"
mkdir -p "$OUT"
cp -f "$BIN" "$OUT/passmanutil"
chmod 755 "$OUT/passmanutil"
info "Binary: $OUT/passmanutil"

if [ "$INSTALL" -eq 1 ]; then
  info "Installing into ~/.cargo/bin"
  cargo install --path . --force $LOCKED
fi

"$OUT/passmanutil" --version
info "Done. Try: $OUT/passmanutil --help"
