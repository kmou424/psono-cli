default:
    just --list

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

lint:
    cargo clippy --all-targets -- -D warnings

test:
    if command -v blaze >/dev/null 2>&1; then blaze test && exit 0; printf '%s\n' 'blaze test failed; retrying with cargo test (use just test-blaze to diagnose).' >&2; fi; cargo test

test-blaze:
    blaze test

test-cargo:
    cargo test

check:
    just fmt-check && just lint && just test

build:
    cargo build --release

install:
    cargo build --release && install -Dm755 target/release/psono-cli ~/.local/bin/psono-cli
