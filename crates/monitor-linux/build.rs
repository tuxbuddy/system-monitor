//! ebpf feature（issue #53）：把 bpf/runqlat.c 编译成 eBPF ELF 供 Aya 加载。
//! feature 关闭时直接返回——clang 不是默认构建的依赖。

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/runqlat.c");
    if std::env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("runqlat.o");
    let status = Command::new("clang")
        .args(["-target", "bpf", "-O2", "-g", "-Wall", "-c", "bpf/runqlat.c", "-o"])
        .arg(&out)
        .status();
    match status {
        Ok(s) if s.success() => {}
        other => panic!(
            "ebpf feature 需要 clang 编译 bpf/runqlat.c（结果：{other:?}）。             请安装 clang（apt-get install clang / brew install llvm）后重试，             或不启用 ebpf feature 构建。"
        ),
    }
}
