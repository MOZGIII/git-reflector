#!/bin/bash
set -euo pipefail

# Git for Windows ships a `link.exe` of its own, which shadows the MSVC linker.
rm -f "C:\\Program Files\\Git\\usr\\bin\\link.exe"

.github/scripts/zig.sh
.github/scripts/cargo-zigbuild.sh
