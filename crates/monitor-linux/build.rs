//! ebpf feature（issue #53）：把 bpf/probes/*.c 编译成 eBPF ELF 供 Aya 加载。
//! feature 关闭时直接返回——clang 不是默认构建的依赖。

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=bpf/common.h");
    println!("cargo:rerun-if-changed=bpf/probes");
    if std::env::var_os("CARGO_FEATURE_EBPF").is_none() {
        return;
    }
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let probes_out = out_dir.join("probes");
    std::fs::create_dir_all(&probes_out).expect("创建 OUT_DIR/probes");
    let src_dir = PathBuf::from("bpf/probes");
    let mut sources: Vec<PathBuf> = std::fs::read_dir(&src_dir)
        .expect("读 bpf/probes")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .collect();
    sources.sort();
    for src in sources {
        let stem = src.file_stem().expect("文件名").to_string_lossy().to_string();
        let out = probes_out.join(format!("{stem}.o"));
        let status = Command::new("clang")
            .args([
                "-target",
                "bpf",
                "-O2",
                "-g",
                "-Wall",
                "-I",
                "bpf",
                "-c",
            ])
            .arg(&src)
            .arg("-o")
            .arg(&out)
            .status();
        match status {
            Ok(s) if s.success() => {}
            other => panic!(
                "ebpf feature 需要 clang 编译 {}（结果：{other:?}）。\n\
                 请安装 clang（apt-get install clang / brew install llvm）后重试，\n\
                 或不启用 ebpf feature 构建。",
                src.display()
            ),
        }
    }
}
