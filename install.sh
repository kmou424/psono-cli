#!/bin/sh
set -eu

repo=https://github.com/kmou424/psono-cli

usage() {
    printf '%s\n' \
        'Usage: install.sh [--canary | --version TAG] [--install-dir DIR]' \
        'Installs the latest stable release of psono-cli by default.' \
        'Use --canary to install the rolling main-branch pre-release.' \
        'Environment variables VERSION and INSTALL_DIR are also supported.'
}

fail() {
    printf 'psono-cli: %s\n' "$*" >&2
    exit 1
}

download() {
    if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
            --output "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget --quiet --https-only -O "$2" "$1"
    else
        fail 'Install curl or wget to download release assets.'
    fi
}

checksum() {
    if command -v sha256sum >/dev/null 2>&1; then
        out=$(sha256sum < "$1") || return 1
        printf '%s\n' "${out%% *}"
    elif command -v shasum >/dev/null 2>&1; then
        out=$(shasum -a 256 < "$1") || return 1
        printf '%s\n' "${out%% *}"
    elif command -v openssl >/dev/null 2>&1; then
        out=$(openssl dgst -sha256 < "$1") || return 1
        printf '%s\n' "${out##* }"
    else
        fail 'Install sha256sum, shasum, or openssl to verify the download.'
    fi
}

detect_target() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) cpu=x86_64 ;;
        aarch64|arm64) cpu=aarch64 ;;
        *) fail "Unsupported CPU architecture: $arch" ;;
    esac
    case "$os" in
        Linux) printf '%s-unknown-linux-gnu\n' "$cpu" ;;
        Darwin)
            if [ "$arch" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || :)" = 1 ]; then
                cpu=aarch64
            fi
            printf '%s-apple-darwin\n' "$cpu"
            ;;
        *) fail "Unsupported operating system: $os" ;;
    esac
}

main() {
    version=${VERSION:-latest}
    dest=${INSTALL_DIR:-"$HOME/.local/bin"}
    explicit_version=false
    canary=false

    while [ "$#" -gt 0 ]; do
        case "$1" in
            --canary)
                [ "$explicit_version" = false ] || fail 'Cannot combine --canary with --version.'
                canary=true
                version=canary
                shift
                ;;
            --version)
                [ "$canary" = false ] || fail 'Cannot combine --canary with --version.'
                [ "$#" -ge 2 ] || fail '--version requires a release tag.'
                explicit_version=true
                version=$2
                shift 2
                ;;
            --version=*)
                [ "$canary" = false ] || fail 'Cannot combine --canary with --version.'
                explicit_version=true
                version=${1#--version=}
                shift
                ;;
            --install-dir)
                [ "$#" -ge 2 ] || fail '--install-dir requires a directory path.'
                dest=$2
                shift 2
                ;;
            --install-dir=*)
                dest=${1#--install-dir=}
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                fail "Unknown option: $1"
                ;;
        esac
    done

    case "$version" in
        latest) base="$repo/releases/latest/download" ;;
        ''|.|..|*[!A-Za-z0-9._-]*) fail "Invalid version: $version" ;;
        *) base="$repo/releases/download/$version" ;;
    esac

    [ -n "$dest" ] || fail 'Install directory cannot be empty.'
    case "$dest" in
        /*|./*|../*) ;;
        *) dest="./$dest" ;;
    esac

    target=$(detect_target)
    archive="psono-cli-$target.tar.gz"

    tmp=$(mktemp -d)
    bin_tmp=
    cleanup() {
        [ -z "$bin_tmp" ] || rm -f "$bin_tmp"
        rm -rf "$tmp"
    }
    trap cleanup 0
    trap 'exit 1' HUP INT TERM

    download "$base/$archive" "$tmp/$archive"
    download "$base/SHA256SUMS" "$tmp/SHA256SUMS"

    expected=$(awk -v archive="$archive" '$2 == archive { print $1 }' "$tmp/SHA256SUMS")
    actual=$(checksum "$tmp/$archive")
    case "$expected" in
        ''|*[!0123456789abcdef]*) fail 'Invalid or missing archive checksum.' ;;
    esac
    [ "${#expected}" -eq 64 ] && [ "$expected" = "$actual" ] || fail 'Archive checksum mismatch.'

    tar -xOzf "$tmp/$archive" psono-cli > "$tmp/psono-cli"
    [ -s "$tmp/psono-cli" ] || fail 'Release archive contains an empty executable.'

    mkdir -p "$dest"
    bin_path="$dest/psono-cli"
    [ ! -d "$bin_path" ] || fail "Expected a file, found a directory at $bin_path."
    bin_tmp=$(mktemp "$dest/.psono-cli.XXXXXXXX")
    cp "$tmp/psono-cli" "$bin_tmp"
    chmod 755 "$bin_tmp"
    mv -f "$bin_tmp" "$bin_path"
    bin_tmp=

    printf 'Installed %s\n' "$bin_path"
}

main "$@"
