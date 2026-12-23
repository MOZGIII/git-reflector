#!/bin/sh
# Installs git-reflector: downloads the binary of a release for this machine, checks it against
# the checksum the release has for it, and puts it in a directory of the user's.
#
#   curl -fsSL https://raw.githubusercontent.com/MOZGIII/git-reflector/master/install.sh | sh
#
# What it goes by, each from the environment:
#   GIT_REFLECTOR_VERSION      the release to install, as its tag says it, such as v1.2.3;
#                              the latest one if unset
#   GIT_REFLECTOR_INSTALL_DIR  where the binary goes; ~/.local/bin if unset
#   GIT_REFLECTOR_RELEASES     where the releases are downloaded from, for a mirror;
#                              https://github.com/MOZGIII/git-reflector/releases if unset
#
# Nothing is run as root, and nothing outside the install directory is changed.
set -eu

# Everything is in functions, and the last line runs them: a script that is piped into a shell
# and cut off part way then does nothing, in place of the part of it that arrived.

say() {
  printf 'git-reflector install: %s\n' "$*" >&2
}

fail() {
  say "$*"
  exit 1
}

# The name the releases have for this machine: the one `rustc` has for the target of the build.
target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$arch" in
    x86_64 | amd64) arch="x86_64" ;;
    aarch64 | arm64) arch="aarch64" ;;
    *) fail "there is no release for the $arch architecture" ;;
  esac
  case "$os" in
    Linux)
      # The binaries are built against glibc, and run on none of the other C libraries.
      if ldd --version 2>&1 | grep -qi musl; then
        fail "there is no release for Linux with musl; the binaries need glibc 2.17 or later"
      fi
      printf '%s-unknown-linux-gnu\n' "$arch"
      ;;
    Darwin)
      if [ "$arch" != "aarch64" ]; then
        fail "there is no release for macOS on Intel; only for Apple silicon"
      fi
      printf '%s-apple-darwin\n' "$arch"
      ;;
    *) fail "there is no release for $os; on Windows, download the archive from the releases page" ;;
  esac
}

# Downloads the URL $1 to the file $2.
download() {
  if command -v curl >/dev/null 2>&1; then
    curl --fail --silent --show-error --location --output "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget --quiet --output-document="$2" "$1"
  else
    fail "neither curl nor wget is here to download with"
  fi
}

# Prints the SHA-256 of the file $1.
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  else
    fail "neither sha256sum nor shasum is here to check the download with"
  fi
}

main() {
  releases="${GIT_REFLECTOR_RELEASES:-https://github.com/MOZGIII/git-reflector/releases}"
  version="${GIT_REFLECTOR_VERSION:-}"
  install_dir="${GIT_REFLECTOR_INSTALL_DIR:-$HOME/.local/bin}"

  archive="git-reflector-$(target).tar.gz"
  if [ -n "$version" ]; then
    from="$releases/download/$version"
  else
    from="$releases/latest/download"
  fi

  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT

  say "downloading $from/$archive"
  download "$from/$archive" "$work/$archive" ||
    fail "the download failed; is there a release${version:+ $version} with $archive?"
  download "$from/$archive.sha256" "$work/$archive.sha256" ||
    fail "the release has no checksum for $archive, so the download can't be checked"

  expected="$(cut -d ' ' -f 1 "$work/$archive.sha256")"
  actual="$(sha256 "$work/$archive")"
  if [ "$expected" != "$actual" ]; then
    fail "the download is not what the release says it is: its SHA-256 is $actual, not $expected"
  fi

  tar -xzf "$work/$archive" -C "$work" git-reflector
  mkdir -p "$install_dir"
  # Put in place under another name first, so that a binary that is running is replaced whole.
  cp "$work/git-reflector" "$install_dir/.git-reflector.new"
  chmod 755 "$install_dir/.git-reflector.new"
  mv -f "$install_dir/.git-reflector.new" "$install_dir/git-reflector"

  say "installed $("$install_dir/git-reflector" --version) to $install_dir/git-reflector"
  case ":$PATH:" in
    *":$install_dir:"*) ;;
    *) say "$install_dir is not on your PATH; add it, or run the binary by its whole path" ;;
  esac
  say "next: git-reflector init"
}

main "$@"
