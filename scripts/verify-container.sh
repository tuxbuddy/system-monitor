#!/usr/bin/env bash
# 在本机容器里跑完整验证：构建 + 单测 + clippy + （可选）依赖治理。
#
# 用法：
#   scripts/verify-container.sh                  # 默认 rust:1.100.1-trixie
#   SM_WITH_DENY=1 scripts/verify-container.sh   # 额外装 cargo-deny / cargo-audit
set -euo pipefail

IMG="${1:-${SM_RUST_IMAGE:-rust:1.100.1-trixie}}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VOL="${SM_TARGET_VOL:-system-monitor-target}"

docker run --rm \
  -v "$ROOT:/src" \
  -v "$VOL:/src/target" \
  -w /src \
  -e PATH=/usr/local/cargo/bin:/usr/local/rustup/bin:/usr/local/bin:/usr/bin:/bin \
  -e CARGO_TERM_COLOR=never \
  -e SM_WITH_DENY="${SM_WITH_DENY:-0}" \
  "$IMG" bash -c '
set -euo pipefail
echo "== build (纯 TUI) =="
cargo build --release --workspace --no-default-features
echo "== 安装 clippy 组件 =="
rustup component add clippy || true
echo "== test (纯 TUI) =="
cargo test --workspace --no-default-features
echo "== clippy (桌面版依赖集) =="
cargo clippy --workspace --all-targets -- -D warnings
echo "== clippy (纯 TUI) =="
cargo clippy --workspace --no-default-features --all-targets -- -D warnings
if [ "${SM_WITH_DENY:-0}" = "1" ]; then
  echo "== cargo deny / audit =="
  cargo install cargo-deny --locked || true
  cargo deny check licenses bans
  cargo install cargo-audit --locked || true
  cargo audit
fi
echo "== container verification OK =="
'
