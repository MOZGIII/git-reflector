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
  unzip -q -o -d "$INSTALL_PATH" "$FILE" cargo-zigbuild.exe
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
