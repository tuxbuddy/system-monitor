//! 本地 PKI 生成（#38 验证用）：CA + Agent 证书 + 控制端证书 + CRL。
//!
//! 用法：
//! ```bash
//! cargo run --example gen-pki -- --dir ./pki [--revoke-control]
//! ```
//!
//! 产物：ca.crt / agent.crt+agent.key / control.crt+control.key / control.crl，
//! 以及两份证书的 SHA-256 指纹（控制端用它 pin Agent 证书）。

#[path = "../pki_common.rs"]
mod pki;

use std::path::PathBuf;

fn main() {
    let mut dir = PathBuf::from("./pki");
    let mut revoke_control = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--dir" => dir = PathBuf::from(args.next().unwrap_or_else(|| "./pki".to_string())),
            "--revoke-control" => revoke_control = true,
            "--help" | "-h" => {
                println!("用法: gen-pki --dir <目录> [--revoke-control]");
                return;
            }
            other => {
                eprintln!("未知参数：{other}");
                std::process::exit(2);
            }
        }
    }
    match pki::generate(&dir, revoke_control) {
        Ok(p) => {
            println!("PKI 已生成于 {}", p.dir.display());
            println!("agent_fingerprint={}", p.agent_fingerprint);
            println!("control_fingerprint={}", p.control_fingerprint);
            println!("crl={}", p.crl.display());
        }
        Err(e) => {
            eprintln!("生成失败：{e}");
            std::process::exit(1);
        }
    }
}
