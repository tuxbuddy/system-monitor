//! 跨语言解析一致性测试（#43）：跑共享黄金向量。
//!
//! 向量文件：docs/superpowers/specs/2026-12-12-bpf-event-vectors.json
//! Go 侧同源测试：interop/bpf-schema-go（CI job: interop-go）。
//!
//! 两侧对同一份事件必须给出一致的判定与错误码；否则说明契约漂移。

use std::path::{Path, PathBuf};

use monitor_core::probeschema;
use serde_json::Value;

fn vectors_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/superpowers/specs/2026-12-12-bpf-event-vectors.json")
}

fn load_vectors() -> Value {
    let path = vectors_path();
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("读取向量文件 {} 失败：{e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("向量文件不是合法 JSON：{e}"))
}

#[test]
fn vectors_file_exists() {
    let path = vectors_path();
    assert!(path.exists(), "缺少黄金向量文件：{}", path.display());
}

#[test]
fn kind_table_matches_shared_vectors() {
    let v = load_vectors();
    let kinds = v["kinds"].as_array().expect("kinds 必须是数组");
    assert_eq!(
        kinds.len(),
        probeschema::EVENT_KINDS.len(),
        "kind 数量与共享向量不一致"
    );
    for (i, k) in probeschema::EVENT_KINDS.iter().enumerate() {
        let j = &kinds[i];
        assert_eq!(j["kind"].as_str(), Some(k.kind), "第 {i} 个 kind 不一致");
        assert_eq!(j["unit"].as_str(), Some(k.unit), "kind {} 单位不一致", k.kind);
    }
}

#[test]
fn event_cases_follow_contract() {
    let v = load_vectors();
    let cases = v["event_cases"].as_array().expect("event_cases 必须是数组");
    assert!(!cases.is_empty(), "事件用例不能为空");
    for c in cases {
        let name = c["name"].as_str().expect("用例要有 name");
        let expect = c["expect"].as_str().expect("用例要有 expect");
        let event = &c["event"];
        match expect {
            "valid" => {
                assert!(
                    probeschema::validate_event(event).is_ok(),
                    "{name} 应通过校验，实际失败"
                );
            }
            "invalid" => {
                let code = c["error_code"].as_str().expect("invalid 用例要有 error_code");
                let err = probeschema::validate_event(event)
                    .expect_err(&format!("{name} 应被拒绝，实际通过"));
                assert_eq!(err.code(), code, "{name} 错误码不一致");
            }
            other => panic!("{name} 的 expect 取值非法：{other}"),
        }
    }
}

#[test]
fn histogram_cases_follow_contract() {
    let v = load_vectors();
    let cases = v["histogram_cases"].as_array().expect("histogram_cases 必须是数组");
    assert!(!cases.is_empty(), "直方图用例不能为空");
    for c in cases {
        let name = c["name"].as_str().expect("用例要有 name");
        let expect = c["expect"].as_str().expect("用例要有 expect");
        let histogram = &c["histogram"];
        match expect {
            "valid" => {
                assert!(
                    probeschema::validate_histogram(histogram).is_ok(),
                    "{name} 应通过校验，实际失败"
                );
            }
            "invalid" => {
                let code = c["error_code"].as_str().expect("invalid 用例要有 error_code");
                let err = probeschema::validate_histogram(histogram)
                    .expect_err(&format!("{name} 应被拒绝，实际通过"));
                assert_eq!(err.code(), code, "{name} 错误码不一致");
            }
            other => panic!("{name} 的 expect 取值非法：{other}"),
        }
    }
}

#[test]
fn valid_events_map_into_evidence_contract() {
    let v = load_vectors();
    let cases = v["event_cases"].as_array().expect("event_cases 必须是数组");
    let mut mapped = 0usize;
    for c in cases {
        if c["expect"].as_str() != Some("valid") {
            continue;
        }
        let rec = probeschema::event_to_evidence(&c["event"], "res_local", "system-monitor", 1)
            .expect("合规事件应能转成证据");
        assert_eq!(rec.quality, monitor_core::evidence::Quality::Valid);
        assert!(rec.value.is_some(), "证据必须带读数");
        assert!(rec.unit.is_some(), "证据必须带单位");
        assert!(monitor_core::evidence::is_valid_kind(&rec.kind), "kind 不合法：{}", rec.kind);
        mapped += 1;
    }
    assert!(mapped > 0, "至少要有一个可映射事件");
}
