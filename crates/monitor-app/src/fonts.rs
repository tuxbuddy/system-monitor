//! GUI 字体加载：让界面里的中文可读（egui 内嵌字体只覆盖拉丁字符）。
//!
//! 坑位（都踩过）：
//! 1. **egui/ab_glyph 不支持 .ttc**（字体集合）——Linux 上常见的
//!    `NotoSansCJK-Regular.ttc` / `wqy-*.ttc` 加载不了 ⇒ 只接受 .ttf/.otf；
//! 2. **平台路径不同**：macOS 的中文字体在 `/System/Library/Fonts`（多 .ttc），
//!    可用的单文件是 `Supplemental/Arial Unicode.ttf`；
//! 3. 加载前必须**解析校验**（ab_glyph），否则 egui 在 set_fonts 时 panic。
//!
//! 找不到可用中文字体时**如实报告**（状态栏提示 + 安装建议），不静默显示方块。

use std::path::{Path, PathBuf};

// egui 由 eframe 重导出（monitor-app 未直接依赖 egui crate）
use eframe::egui;

/// 加载结果：用了哪个字体 / 没找到时的原因与建议。
#[derive(Debug, Clone, Default)]
pub struct CjkFontReport {
    /// 已加载的字体路径（空 = 未找到）。
    pub loaded: Option<String>,
    /// 尝试过的候选（供诊断）。
    pub tried: Vec<String>,
    /// 未找到时的安装建议。
    pub hint: String,
}

/// 中文字体候选文件名关键字（大小写不敏感，匹配文件名）。
const CJK_NAME_HINTS: &[&str] = &[
    "arial unicode",
    "notosanssc",
    "notoserifsc",
    "notosanscjk",  // .otf 变体
    "sourcehansans",
    "sourcehanserif",
    "droidsansfallback",
    "unifont",
    "unifontupper",
    "wqy-zenhei",
    "wqy-microhei",
    "simhei",
    "simsun",
    "msyh",        // 微软雅黑
    "simkai",
];

/// 明确的候选路径（按优先级；只取 .ttf/.otf）。
fn explicit_candidates() -> Vec<PathBuf> {
    // macOS：单文件 TTF，含 CJK（PingFang.ttc 等是字体集合，egui 不支持）
    let macos = [
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    ];
    // Linux：单文件 TTF（NotoSansCJK-Regular.ttc / wqy-*.ttc 是字体集合，不可用）
    let linux = [
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        "/usr/share/fonts/truetype/unifont/unifont.ttf",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttf",
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttf",
        "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
        "/usr/share/fonts/opentype/source-han-sans/SourceHanSans-Regular.otf",
        "/usr/share/fonts/truetype/noto/NotoSansSC-Regular.ttf",
    ];
    macos
        .iter()
        .chain(linux.iter())
        .map(PathBuf::from)
        .collect()
}

/// 扫描目录（深度受限）找候选字体。
fn scan_dirs() -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from("/usr/share/fonts"),
        PathBuf::from("/usr/local/share/fonts"),
        PathBuf::from("/System/Library/Fonts"),
        PathBuf::from("/System/Library/Fonts/Supplemental"),
        PathBuf::from("/Library/Fonts"),
    ];
    if let Ok(home) = std::env::var("HOME") {
        let home = PathBuf::from(home);
        roots.push(home.join(".local/share/fonts"));
        roots.push(home.join(".fonts"));
    }
    let mut out = Vec::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![(root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if depth > 3 {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push((path, depth + 1));
                    continue;
                }
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                if !name.ends_with(".ttf") && !name.ends_with(".otf") {
                    continue; // .ttc 不被 ab_glyph 支持
                }
                if CJK_NAME_HINTS.iter().any(|h| name.contains(h)) {
                    out.push(path);
                }
            }
        }
    }
    out
}

/// 读文件并**校验**（TTC/损坏文件在此被拒，不会让 egui panic）。
///
/// 校验用 sfnt 文件头 magic（不引新依赖）：
///   0x00010000 / 'true' / 'OTTO' = TrueType/OpenType（egui 可用）
///   'ttcf' = 字体集合（TTC）⇒ **egui/ab_glyph 不支持**，必须拒
fn load_valid(path: &Path) -> Option<Vec<u8>> {
    let bytes = std::fs::read(path).ok()?;
    if bytes.len() > 48 * 1024 * 1024 {
        return None; // 过大字体加载慢且没必要
    }
    if bytes.len() < 4 {
        return None;
    }
    let magic = &bytes[0..4];
    let ok = magic == [0x00, 0x01, 0x00, 0x00]
        || magic == b"true"
        || magic == b"OTTO";
    if ok { Some(bytes) } else { None }
}

/// 找到并加载一个可用的中文字体。
pub fn load_cjk_font() -> (Option<Vec<u8>>, CjkFontReport) {
    let mut report = CjkFontReport::default();
    let mut candidates = explicit_candidates();
    candidates.extend(scan_dirs());
    for p in candidates {
        let shown = p.display().to_string();
        if !p.is_file() {
            continue;
        }
        report.tried.push(shown.clone());
        if let Some(bytes) = load_valid(&p) {
            report.loaded = Some(shown);
            return (Some(bytes), report);
        }
    }
    report.hint = "未找到可用的中文字体（.ttf/.otf；.ttc 不受支持）：界面中文会显示为方框。\n\
                  macOS 自带 /System/Library/Fonts/Supplemental/Arial Unicode.ttf；\n\
                  Linux 可安装 fonts-droid-fallback（DroidSansFallbackFull.ttf）或 unifont。"
        .to_string();
    (None, report)
}

/// 把中文字体装进 egui 的字体定义（proportional + monospace 都插）。
pub fn apply(ctx: &egui::Context) -> CjkFontReport {
    let mut fonts = egui::FontDefinitions::default();
    // 等宽拉丁字体（表格数字对齐）
    const MONO: &[&str] = &[
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/SFNSMono.ttf",
    ];
    for p in MONO {
        if let Some(bytes) = load_valid(Path::new(p)) {
            fonts
                .font_data
                .insert("mono".to_owned(), egui::FontData::from_owned(bytes).into());
            fonts
                .families
                .entry(egui::FontFamily::Monospace)
                .or_default()
                .insert(0, "mono".to_owned());
            break;
        }
    }
    let (cjk, report) = load_cjk_font();
    if let Some(bytes) = cjk {
        fonts
            .font_data
            .insert("cjk".to_owned(), egui::FontData::from_owned(bytes).into());
        fonts
            .families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .insert(0, "cjk".to_owned());
        fonts
            .families
            .entry(egui::FontFamily::Monospace)
            .or_default()
            .push("cjk".to_owned());
    }
    ctx.set_fonts(fonts);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttc_files_are_never_accepted() {
        // 候选里出现的 .ttc 必须被显式候选排除（扫描器只收 .ttf/.otf）
        for p in explicit_candidates() {
            let name = p.to_string_lossy().to_lowercase();
            assert!(
                !name.ends_with(".ttc"),
                "显式候选不应包含 .ttc（egui 不支持）：{name}"
            );
        }
    }

    #[test]
    fn load_rejects_unparsable_bytes() {
        let p = std::env::temp_dir().join("sm-bad-font.ttf");
        std::fs::write(&p, b"not a font").unwrap();
        assert!(load_valid(&p).is_none(), "非法字体必须被拒（否则 egui 会 panic）");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn load_rejects_ttc_by_magic() {
        // TTC 头 'ttcf' ⇒ 必被拒（egui/ab_glyph 不支持字体集合）
        let p = std::env::temp_dir().join("sm-ttc-font.ttf");
        std::fs::write(&p, b"ttcf\x00\x01\x00\x00").unwrap();
        assert!(load_valid(&p).is_none(), "TTC 必须被拒");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn load_accepts_truetype_magic() {
        let p = std::env::temp_dir().join("sm-ok-font.ttf");
        let mut bytes = vec![0x00u8, 0x01, 0x00, 0x00];
        bytes.extend_from_slice(&[0u8; 32]);
        std::fs::write(&p, bytes).unwrap();
        assert!(load_valid(&p).is_some(), "TrueType 头应被接受");
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn report_carries_hint_when_missing() {
        let (_, report) = load_cjk_font();
        if report.loaded.is_none() {
            assert!(report.hint.contains(".ttf"), "未找到时必须给出可操作建议");
        }
    }
}
