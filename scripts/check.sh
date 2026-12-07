#!/usr/bin/env bash
# All quality and security gates of opngw-storage. There is deliberately no CI: run this before every push.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
export CARGO_INCREMENTAL=0

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

step "Version matches the release tags"
"$ROOT/scripts/check-version.sh"

step "Rust: formatting"
cargo fmt --all --check

step "Rust: Clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings

step "Rust: tests"
cargo test --workspace --locked

step "Rust: cargo deny"
cargo deny --locked check

step "Rust: cargo audit"
cargo audit --deny warnings

step "Fuzzing: short run per target (OPNGW_FUZZ_SECONDS, default 15)"
for target in $(cargo +nightly fuzz list --fuzz-dir fuzz); do
  cargo +nightly fuzz run --fuzz-dir fuzz "$target" -- \
    -max_total_time="${OPNGW_FUZZ_SECONDS:-15}" -rss_limit_mb=2048
done

step "Secret scan"
gitleaks dir --no-banner --redact --config .gitleaks.toml .

printf '\n\033[1;32mAll gates green.\033[0m\n'
