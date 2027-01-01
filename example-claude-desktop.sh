#!/bin/bash
# Fetch two official Claude Desktop builds, check their published SHA-256, compare them.
# About 860 MB of downloads the first time. Nothing is installed or launched.
set -euo pipefail
cd "$(dirname "$0")"; mkdir -p builds reports
get() { # version commit sha256
  local d="builds/$1"; [ -d "$d/Claude.app" ] && return
  curl -fsS -o "$d.zip" "https://downloads.claude.ai/releases/darwin/universal/$1/Claude-$2.zip"
  echo "$3  $d.zip" | shasum -a 256 -c - && mkdir -p "$d" && ditto -x -k "$d.zip" "$d" && rm "$d.zip"
}
# Versions and hashes are from the Homebrew cask history (Casks/c/claude.rb), 2026-12-24 and 2026-12-31.
get 20.3155.1 36341367c8cb1f07dc05a61b28902830e86018f4 0b9b6cd05c500d56c5bb2ac48a2fdbd3e13206d7e8577eb3d49cef2da717bea4 &
get 20.12914.0 c0a659259ee1fa5e00247be63d1a97ab0588ab31 d96a2f6ca50aa10a2ebdb256f4d3b0de1b1e66a35552de24b405daafa516d5ba & 
for j in $(jobs -p); do wait "$j"; done
python3 -I appdiff.py diff builds/20.3155.1/Claude.app builds/20.12914.0/Claude.app --out reports
# Optional: also look for local traces in this Mac's own Claude profile (host names, counts, dates).
if [ "${1:-}" = "--with-profile" ]; then
  python3 -I appdiff.py evidence reports/report.json --profile "$HOME/Library/Application Support/Claude" --logs "$HOME/Library/Logs/Claude" --out reports
fi
