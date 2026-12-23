#!/bin/bash
# Installs cargo-zigbuild next to the job's other cargo subcommands.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

read -r URL SHA256 < <(build-utils/cargo-zigbuild-release-asset)
FILE="$(basename "$URL")"
.github/scripts/download-verified "$URL" "$SHA256" "$FILE"

case "$(uname -s)" in
"MINGW"* | "MSYS"*)
  INSTALL_PATH="$HOME/.cargo/bin"
  mkdir -p "$INSTALL_PATH"
  # A runner's shell has no `unzip`, and its own `tar` reads no zip archives: the `tar` that
  # comes with Windows does, and takes its paths as Windows writes them.
  "$(cygpath --unix "$SYSTEMROOT")/System32/tar.exe" \
    -xf "$(cygpath --windows "$FILE")" -C "$(cygpath --windows "$INSTALL_PATH")" cargo-zigbuild.exe
  ;;
*)
  # The archive holds the binary in a directory named after the release.
  INSTALL_PATH="/usr/local/bin"
  DIR="$(basename "$FILE" .tar.xz)"
  sudo tar -C "$INSTALL_PATH" --strip-components=1 -xJf "$FILE" "$DIR/cargo-zigbuild"
  ;;
esac

rm "$FILE"
"$INSTALL_PATH/cargo-zigbuild" --version
