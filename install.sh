#!/bin/sh
set -eu

fail() {
    printf '%s\n' "$1" >&2
    exit 1
}

case "$(uname -s)" in
    Linux) platform=unknown-linux-gnu ;;
    Darwin) platform=apple-darwin ;;
    *) fail 'Unsupported operating system.' ;;
esac
case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) arch=aarch64 ;;
    *) fail 'Unsupported CPU architecture.' ;;
esac

archive="psono-cli-$arch-$platform.tar.gz"
releases=https://github.com/kmou424/psono-cli/releases
case "${VERSION:-latest}" in
    latest) base="$releases/latest/download" ;;
    *[!A-Za-z0-9._-]*|.|..) fail 'Invalid VERSION.' ;;
    *) base="$releases/download/$VERSION" ;;
esac
dest=${INSTALL_DIR:-"$HOME/.local/bin"}
case "$dest" in
    /*|./*|../*) ;;
    *) dest="./$dest" ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
    checksum() { sha256sum "$1"; }
elif command -v shasum >/dev/null 2>&1; then
    checksum() { shasum -a 256 "$1"; }
else
    fail 'Install sha256sum or shasum to verify the download.'
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' 0
trap 'exit 1' HUP INT TERM

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --output "$tmp/$archive" "$base/$archive"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --output "$tmp/SHA256SUMS" "$base/SHA256SUMS"
expected=$(awk -v archive="$archive" '$2 == archive { print $1 }' "$tmp/SHA256SUMS")
actual=$(checksum "$tmp/$archive")
actual=${actual%% *}
case "$expected" in
    ''|*[!0123456789abcdef]*) fail 'Invalid or missing archive checksum.' ;;
esac
[ "${#expected}" -eq 64 ] && [ "$expected" = "$actual" ] || fail 'Archive checksum mismatch.'

tar -xOzf "$tmp/$archive" psono-cli > "$tmp/psono-cli"
[ -s "$tmp/psono-cli" ] || fail 'Release archive contains an empty executable.'
mkdir -p "$dest"
install -m 755 "$tmp/psono-cli" "$dest/psono-cli"
printf 'Installed %s\n' "$dest/psono-cli"
