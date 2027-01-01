#!/usr/bin/env bash
# SessionStart hook: ready a Claude Code cloud session to build and check
# identity-stack. Local sessions skip it; a local machine is already set up.
#
# Never blocks the session: each step reports and moves on. Its output lands in
# the session's context, so it says what is missing rather than failing.
set -uo pipefail
[[ "${CLAUDE_CODE_REMOTE:-}" == true ]] || exit 0
cd "${CLAUDE_PROJECT_DIR:-.}" || exit 0
root=$PWD

note() { echo "cloud-setup: $*"; }

# Later commands in the session run in a fresh shell. Put directories on its
# PATH through CLAUDE_ENV_FILE when the harness provides one.
persist_path() {
  [[ -n "${CLAUDE_ENV_FILE:-}" ]] && echo "export PATH=\"$1:\$PATH\"" >> "$CLAUDE_ENV_FILE"
  return 0
}

# Download a release archive and extract it only if its SHA-256 matches the
# pinned one. Nothing fetched from the network is executed unchecked.
fetch_verified() { # url sha256 destdir [tar flags...]
  local url=$1 sum=$2 dest=$3 tmp
  shift 3
  tmp=$(mktemp) || return 1
  if curl -fsSL "$url" -o "$tmp" 2> /dev/null \
    && echo "$sum  $tmp" | sha256sum -c --status - \
    && mkdir -p "$dest" && tar -x -f "$tmp" -C "$dest" "$@"; then
    rm -f "$tmp"
    return 0
  fi
  rm -f "$tmp"
  return 1
}

# uv runs the backend's Python.
if ! command -v uv > /dev/null; then
  case "$(uname -m)" in
    x86_64) uv_arch=x86_64 uv_sum=68a509da24b06b4223a1c0175fb5eb5bc79342b76cbeff0cfe51ac3f5b17b6b2 ;;
    aarch64 | arm64) uv_arch=aarch64 uv_sum=9bf43b4d1a07665bf64d4c4e710930b382321a785e0eb10aac07f46471f86a31 ;;
    *) uv_arch= ;;
  esac
  if [[ -n "$uv_arch" ]]; then
    fetch_verified "https://github.com/astral-sh/uv/releases/download/0.12.5/uv-$uv_arch-unknown-linux-gnu.tar.gz" \
      "$uv_sum" "$HOME/.local/bin" -z --strip-components=1
  fi
  export PATH="$HOME/.local/bin:$PATH"
  persist_path "$HOME/.local/bin"
fi
if command -v uv > /dev/null; then
  note "uv $(uv --version 2>&1)"
else
  note "uv is missing and could not be installed; check the environment's network access"
fi

# CI runs the backend on Python 3.14.
if uv python install 3.14 > /dev/null 2>&1; then
  note "python 3.14 installed"
else
  note "python 3.14 could not be installed"
fi

if (cd backend && uv sync --locked --python 3.14 > /dev/null 2>&1); then
  note "backend deps synced (backend/.venv)"
  # Put ruff and pytest on PATH for the whole session.
  persist_path "$root/backend/.venv/bin"
else
  note "uv sync failed; backend deps are missing"
fi

# CI runs the frontend on Node 26, at or above the engines floor in
# frontend/package.json. frontend/.npmrc sets engine-strict, so an older 26.x
# fails npm ci; ask npm itself rather than copy the floor here.
node_major() { node --version 2> /dev/null | sed -E 's/^v([0-9]+).*/\1/'; }
node_fits() {
  [[ "$(node_major)" == 26 ]] && command -v npm > /dev/null || return 1
  local out
  out=$(cd frontend && npm ci --dry-run 2>&1)
  [[ "$out" != *EBADENGINE* ]]
}
if ! node_fits; then
  export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
  # nvm does not support nounset, so relax it around nvm only.
  set +u
  # shellcheck disable=SC1091
  [[ -s "$NVM_DIR/nvm.sh" ]] && . "$NVM_DIR/nvm.sh" > /dev/null 2>&1
  if command -v nvm > /dev/null; then
    nvm install 26 > /dev/null 2>&1 && nvm use 26 > /dev/null 2>&1
  else
    # No nvm: unpack the official Node 26 release, checksum-pinned.
    case "$(uname -m)" in
      x86_64) node_arch=x64 node_sum=9d71dc178e15eb59247e7acfc863b1ad501d0c8feffbec81ff775d43cfb0e8f1 ;;
      aarch64 | arm64) node_arch=arm64 node_sum=99064162db575e6a4cf77a6c34ea278b41d535808078766ec6ebd833915e872b ;;
      *) node_arch= ;;
    esac
    node_home="$HOME/.local/node-v26.14.0"
    if [[ -n "$node_arch" ]] \
      && fetch_verified "https://nodejs.org/dist/v26.14.0/node-v26.14.0-linux-$node_arch.tar.xz" \
        "$node_sum" "$node_home" -J --strip-components=1; then
      export PATH="$node_home/bin:$PATH"
      hash -r
    fi
  fi
  set -u
fi
if node_fits; then
  note "node $(node --version)"
  persist_path "$(dirname "$(command -v node)")"
else
  note "node 26 at the frontend's engines floor is not available (found: $(node --version 2>&1)); npm ci will fail"
fi

if (cd frontend && npm ci > /dev/null 2>&1); then
  note "frontend deps installed"
else
  note "npm ci failed; frontend deps are missing"
fi

if docker info > /dev/null 2>&1; then
  note "docker is available: make test-unit can run"
else
  note "no Docker: unit tests that need the test stack run in CI only"
fi

# CI and the lens reviews come back through GitHub. Say which route works.
if gh auth status > /dev/null 2>&1; then
  note "gh is authenticated"
else
  note "gh is not authenticated: read PRs, checks and reviews with the GitHub connector tools"
fi
exit 0
