#!/usr/bin/env bash
# Registers this machine as a self-hosted GitHub Actions runner for this repository and
# starts it as a background service (launchd on macOS, systemd on Linux).
#
#   .github/runners/setup-runner.sh [install-dir]
#
# Needs the GitHub CLI signed in (`gh auth login`) as a repository admin. Labels: self-hosted,
# plus the OS (macOS / Linux) and architecture GitHub adds by default. Then point
# SELF_HOSTED_FALLBACK (or CI_RUNNERS) at those labels; see desktop/README.md.
set -euo pipefail

repo=$(gh repo view --json nameWithOwner --jq .nameWithOwner)
dir=${1:-"$HOME/actions-runner-${repo#*/}"}
name="$(hostname -s)-${repo#*/}"

case "$(uname -s)" in
  Darwin) os=osx ;;
  Linux) os=linux ;;
  *) echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  arm64 | aarch64) arch=arm64 ;;
  x86_64) arch=x64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

version=$(gh api repos/actions/runner/releases/latest --jq .tag_name | sed 's/^v//')
echo "Installing runner $version for $repo in $dir as $name"

mkdir -p "$dir"
cd "$dir"
if [ ! -x ./config.sh ]; then
  curl -fsSL "https://github.com/actions/runner/releases/download/v$version/actions-runner-$os-$arch-$version.tar.gz" | tar xz
fi

token=$(gh api -X POST "repos/$repo/actions/runners/registration-token" --jq .token)
./config.sh --unattended --replace --url "https://github.com/$repo" --token "$token" --name "$name" --work _work

if [ "$os" = linux ]; then
  sudo ./svc.sh install "$USER"
  sudo ./svc.sh start
else
  ./svc.sh install
  ./svc.sh start
fi

echo
echo "Runner $name is registered. Check it with:"
echo "  gh api repos/$repo/actions/runners --jq '.runners[] | [.name, .status] | @tsv'"
