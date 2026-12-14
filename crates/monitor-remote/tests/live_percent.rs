//! 真机差值复现（#79 后续）：SM_LIVE_HOST=10.10.10.11 cargo test -p monitor-remote --test live_percent -- --nocapture
use monitor_remote::remote::{collect, SshTarget};

#[test]
fn live_percent_across_frames() {
    let Ok(host) = std::env::var("SM_LIVE_HOST") else {
        return;
    };
    let target = SshTarget::parse(host.trim()).expect("bad host");
    let mut prev = None;
    let s1 = collect(&target, &mut prev).expect("frame1");
    println!(
        "frame1: total={:.1} cores={:?} procs={}",
        s1.usage.total_percent, s1.usage.core_percent, s1.usage.procs.len()
    );
    std::thread::sleep(std::time::Duration::from_secs(3));
    let s2 = collect(&target, &mut prev).expect("frame2");
    println!(
        "frame2: total={:.1} cores={:?}",
        s2.usage.total_percent, s2.usage.core_percent
    );
    println!("frame1 load={:?} frame2 load={:?}", s1.usage.load, s2.usage.load);
    // 两帧差值的形状判据：核数一致、百分比在合法区间、进程列表非空
    assert_eq!(
        s1.usage.core_percent.len(),
        s2.usage.core_percent.len(),
        "两帧核数应一致"
    );
    assert!((0.0..=100.0).contains(&s2.usage.total_percent));
    assert!(s2.usage.core_percent.iter().all(|p| (0.0..=100.0).contains(p)));
    assert!(!s2.usage.procs.is_empty(), "应解析到远端进程列表");
}
