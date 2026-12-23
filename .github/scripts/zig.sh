#!/bin/bash
# Installs Zig, for `cargo zigbuild`, and puts it on the job's PATH.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

read -r URL SHA256 < <(build-utils/zig-release-asset)
FILE="$(basename "$URL")"
.github/scripts/download-verified "$URL" "$SHA256" "$FILE"

case "$(uname -s)" in
"MINGW"* | "MSYS"*)
  INSTALL_PATH="C:/zig"
  EXTRACT_DIR="$(mktemp -d)"
  # A runner's shell has no `unzip`, and its own `tar` reads no zip archives: the `tar` that
  # comes with Windows does, and takes its paths as Windows writes them.
  "$(cygpath --unix "$SYSTEMROOT")/System32/tar.exe" \
    -xf "$(cygpath --windows "$FILE")" -C "$(cygpath --windows "$EXTRACT_DIR")"
  mkdir -p "$(dirname "$INSTALL_PATH")"
  mv "$EXTRACT_DIR/$(basename "$FILE" .zip)" "$INSTALL_PATH"
  ;;
*)
  INSTALL_PATH="/usr/local/zig"
  sudo mkdir -p "$INSTALL_PATH"
  sudo tar -C "$INSTALL_PATH" --strip-components=1 -xJf "$FILE"
  ;;
esac

rm "$FILE"
"$INSTALL_PATH/zig" version
printf "%s\n" "$INSTALL_PATH" >>"$GITHUB_PATH"
