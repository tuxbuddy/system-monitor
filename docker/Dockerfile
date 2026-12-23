# system-monitor 容器构建（#39 证据契约 / #38 mTLS 传输的本机验证用）
#
# 用法：
#   docker build -f docker/Dockerfile -t system-monitor:verify .
#   docker run --rm system-monitor:verify --tui
#
# 构建阶段用 rust:1.100.1-trixie（与仓库 edition 2024 / Rust 1.85+ 要求一致），
# 只构建纯 TUI 形态（--no-default-features），因此不需要图形系统库。

FROM rust:1.100.1-trixie AS build
WORKDIR /src
ENV CARGO_TERM_COLOR=always
COPY . .
RUN cargo build --release --workspace --no-default-features

FROM debian:trixie-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates python3 procps \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/system-monitor /usr/local/bin/system-monitor
ENTRYPOINT ["/usr/local/bin/system-monitor"]
CMD ["--tui"]
