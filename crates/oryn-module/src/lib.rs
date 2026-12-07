//! Surge/Loon/Egern 模块文本输入。保留来源顺序、方言和参数；不执行网络请求或脚本。
mod egern;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub use egern::is_egern_yaml;
pub const MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_LINES: usize = 32768;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModuleFormat {
    Surge,
    Loon,
    Egern,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleSource {
    pub name: String,
    pub line: usize,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ModuleMeta {
    pub name: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub homepage: Option<String>,
    pub icon: Option<String>,
    pub system: Option<String>,
    pub system_version: Option<String>,
    pub core_requirement: Option<String>,
    pub module_type: Option<String>,
    pub arguments_desc: Option<String>,
    pub raw: BTreeMap<String, String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgumentDef {
    pub name: String,
    pub kind: String,
    pub default: Option<String>,
    pub options: Vec<String>,
    pub typed: Option<String>,
    /// Loon `tag=` 显示名与 `desc=` 说明，只用于界面展示。
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub desc: Option<String>,
    pub raw: String,
    pub source: ModuleSource,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewriteRule {
    pub section: String,
    pub text: String,
    pub source: ModuleSource,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptDecl {
    pub text: String,
    pub source: ModuleSource,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleIR {
    pub format: ModuleFormat,
    pub meta: ModuleMeta,
    pub arguments: Vec<ArgumentDef>,
    pub general: Vec<String>,
    pub rules: Vec<String>,
    pub hosts: Vec<String>,
    pub rewrites: Vec<RewriteRule>,
    pub scripts: Vec<ScriptDecl>,
    pub mitm: Vec<String>,
    pub raw_sections: BTreeMap<String, Vec<String>>,
    pub warnings: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);
impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for ParseError {}
fn skip_block_comment(trimmed: &str, in_block: &mut bool) -> bool {
    if *in_block {
        if trimmed.contains("*/") {
            *in_block = false;
        }
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("/*") {
        if !rest.contains("*/") {
            *in_block = true;
        }
        return true;
    }
    false
}

pub fn detect_format(text: &str) -> ModuleFormat {
    let text = text.trim_start_matches('\u{feff}');
    if egern::is_egern_yaml(text) {
        return ModuleFormat::Egern;
    }
    // 转换仓库（Script-Hub / LoonKissSurge 等）经常把 `#!loon_version`、`#!openurl` 等 Loon
    // 注释元数据原样保留在转换后的 Surge 模块中；同时 Surge 3 的位置式 `[Script]`（`http-request ^...`）
    // 与 Loon 旧版语法相似。因此需要通读全文件，按强弱语法特征分层判定，不因单行元数据提前返回。
    let mut section = String::new();
    let mut surge_definitive = false;
    let mut loon_definitive = false;
    let mut surge_strong = false;
    let mut loon_strong = false;
    let mut loon_positional_script = false;
    let mut loon_meta = false;
    let mut surge_meta = false;
    let mut in_block_comment = false;
    for raw in text.lines() {
        let s = raw.trim();
        if s.is_empty() || skip_block_comment(s, &mut in_block_comment) {
            continue;
        }
        if let Some(rest) = s.strip_prefix("#!") {
            let key = rest.split('=').next().unwrap_or("").trim();
            if key.eq_ignore_ascii_case("arguments")
                || key.eq_ignore_ascii_case("arguments-desc")
                || key.eq_ignore_ascii_case("requirement")
            {
                surge_definitive = true;
            } else if key.eq_ignore_ascii_case("category") {
                surge_meta = true;
            } else if key.eq_ignore_ascii_case("loon_version")
                || key.eq_ignore_ascii_case("select")
                || key.eq_ignore_ascii_case("openurl")
                || key.eq_ignore_ascii_case("date")
            {
                loon_meta = true;
            }
            continue;
        }
        if s.starts_with('#') || s.starts_with(';') || s.starts_with("//") {
            continue;
        }
        if s.starts_with('[') && s.ends_with(']') {
            section = s[1..s.len() - 1].trim().to_ascii_lowercase();
            if matches!(section.as_str(), "rewrite" | "argument") {
                loon_definitive = true;
            } else if matches!(
                section.as_str(),
                "body rewrite" | "header rewrite" | "map local" | "panel" | "ssid setting" | "replica"
            ) {
                surge_definitive = true;
            } else if section == "url rewrite" {
                surge_strong = true;
            }
            continue;
        }
        if section == "script" {
            if s.starts_with("request if ")
                || s.starts_with("response if ")
                || s.contains(" then script(")
            {
                loon_definitive = true;
            } else if s.starts_with("http-request ")
                || s.starts_with("http-response ")
                || s.starts_with("cron ")
                || s.starts_with("generic ")
                || s.starts_with("network-changed ")
                || s.starts_with("engine-started ")
                || s.starts_with("profile-reloaded ")
            {
                loon_positional_script = true;
                if let Ok(parts) = split_top(s, ',') {
                    if parts.iter().any(|part| {
                        part.split_once('=').is_some_and(|(k, _)| {
                            let k = k.trim();
                            k.eq_ignore_ascii_case("enabled")
                                || k.eq_ignore_ascii_case("img-url")
                                || k.eq_ignore_ascii_case("tag")
                        })
                    }) {
                        loon_strong = true;
                    }
                }
            } else if let Some((_, rhs)) = s.split_once('=') {
                if rhs.trim_start().starts_with("type=") {
                    surge_definitive = true;
                }
            }
        } else if section == "url rewrite"
            && (s.starts_with("request if ") || s.starts_with("response if "))
        {
            loon_definitive = true;
        } else if section == "general" {
            if let Some((k, v)) = s.split_once('=') {
                let k = k.trim();
                if k.eq_ignore_ascii_case("real-ip") || k.eq_ignore_ascii_case("bypass-tun") {
                    loon_strong = true;
                }
                if v.contains("%APPEND%") || v.contains("%INSERT%") {
                    surge_strong = true;
                }
            }
        } else if section == "mitm" && (s.contains("%APPEND%") || s.contains("%INSERT%")) {
            surge_strong = true;
        }
    }
    if loon_definitive && !surge_definitive {
        ModuleFormat::Loon
    } else if surge_definitive || surge_strong {
        ModuleFormat::Surge
    } else if loon_strong || loon_positional_script || (loon_meta && !surge_meta) {
        ModuleFormat::Loon
    } else {
        ModuleFormat::Surge
    }
}
pub fn parse(text: &str, format: Option<ModuleFormat>) -> Result<ModuleIR, ParseError> {
    parse_named(text, format, "module")
}
pub fn parse_named(
    text: &str,
    format: Option<ModuleFormat>,
    name: &str,
) -> Result<ModuleIR, ParseError> {
    if text.len() > MAX_MODULE_BYTES || text.lines().count() > MAX_LINES {
        return Err(ParseError("module exceeds size or line limit".into()));
    }
    if format == Some(ModuleFormat::Egern) || egern::is_egern_yaml(text) {
        return egern::parse_yaml(text, name);
    }
    let mut out = ModuleIR {
        format: format.unwrap_or_else(|| detect_format(text)),
        meta: Default::default(),
        arguments: vec![],
        general: vec![],
        rules: vec![],
        hosts: vec![],
        rewrites: vec![],
        scripts: vec![],
        mitm: vec![],
        raw_sections: Default::default(),
        warnings: vec![],
    };
    let clean = text.trim_start_matches('\u{feff}');
    let mut section = String::new();
    let mut in_block_comment = false;
    for (i, line) in clean.lines().enumerate() {
        let line = line.trim();
        let source = ModuleSource {
            name: name.into(),
            line: i + 1,
        };
        if skip_block_comment(line, &mut in_block_comment) {
            continue;
        }
        if let Some(meta) = line.strip_prefix("#!") {
            parse_meta(meta, &mut out.meta);
            continue;
        }
        let line = without_comment(line);
        if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.trim().to_ascii_lowercase();
            continue;
        }
        match section.as_str() {
            "argument" => match argument(line, source.clone()) {
                Ok(v) => out.arguments.push(v),
                Err(e) => out.warnings.push(format!("{name}:{}: invalid argument declaration: {e}", i + 1)),
            },
            "general" => out.general.push(line.into()),
            "rule" => out.rules.push(line.into()),
            "host" => out.hosts.push(line.into()),
            "mitm" => out.mitm.push(line.into()),
            "script" => out.scripts.push(ScriptDecl {
                text: line.into(),
                source,
                env: BTreeMap::new(),
            }),
            "url rewrite" | "header rewrite" | "body rewrite" | "map local" | "rewrite" => {
                out.rewrites.push(RewriteRule {
                    section: section.clone(),
                    text: line.into(),
                    source,
                })
            }
            _ => {
                out.raw_sections
                    .entry(section.clone())
                    .or_default()
                    .push(line.into());
            }
        }
    }
    for section in out.raw_sections.keys() {
        out.warnings
            .push(format!("{name}: unsupported section [{section}]"));
    }
    if out.format == ModuleFormat::Surge {
        let meta_line = clean
            .lines()
            .position(|l| {
                l.trim()
                    .strip_prefix("#!")
                    .and_then(|m| m.split_once('='))
                    .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("arguments"))
            })
            .map_or(1, |i| i + 1);
        if let Some(args) = out.meta.raw.get("arguments") {
            // 部分模块把整段 `#!arguments="K1:V1,K2:V2"` 用外层引号包裹，拆分前先剥离。
            let args_unwrapped;
            let args_src = if args.len() >= 2
                && ((args.starts_with('"') && args.ends_with('"'))
                    || (args.starts_with('\'') && args.ends_with('\'')))
                && split_top(args, ',').is_ok_and(|items| items.len() == 1)
            {
                args_unwrapped = unquote(args)?;
                args_unwrapped.as_str()
            } else {
                args.as_str()
            };
            for item in split_top(args_src, ',')? {
                let (key, value) = item
                    .split_once(':')
                    .map_or((item, None), |(k, v)| (k, Some(v)));
                // `key:"a,b"` 的引号只用于保护逗号，替换进 `"{{{key}}}"` 时不能再带一层引号。
                let default = value.map(|v| unquote(v.trim())).transpose()?;
                out.arguments.push(ArgumentDef {
                    name: key.trim().into(),
                    kind: "input".into(),
                    default,
                    options: vec![],
                    typed: None,
                    tag: None,
                    desc: None,
                    raw: item.into(),
                    source: ModuleSource {
                        name: name.into(),
                        line: meta_line,
                    },
                });
            }
        }
    }
    Ok(out)
}
fn parse_meta(line: &str, out: &mut ModuleMeta) {
    let Some((k, v)) = line.split_once('=') else {
        return;
    };
    let k = k.trim().to_ascii_lowercase();
    let v = v.trim().to_owned();
    out.raw.insert(k.clone(), v.clone());
    match k.as_str() {
        "name" => out.name = Some(v),
        "desc" => out.description = Some(v),
        "author" => out.author = Some(v),
        "homepage" => out.homepage = Some(v),
        "icon" => out.icon = Some(v),
        "system" => out.system = Some(v),
        "system_version" => out.system_version = Some(v),
        "requirement" => out.core_requirement = Some(v),
        "type" => out.module_type = Some(v),
        "arguments-desc" => out.arguments_desc = Some(v),
        _ => {}
    }
}
fn argument(line: &str, source: ModuleSource) -> Result<ArgumentDef, ParseError> {
    let (name, raw) = line
        .split_once('=')
        .ok_or_else(|| ParseError("argument needs =".into()))?;
    let parts = split_top(raw, ',')?;
    let kind = parts.first().copied()
        .ok_or_else(|| ParseError("argument declaration is empty".into()))?;
    if name.trim().is_empty() {
        return Err(ParseError("argument name is empty".into()));
    }
    if !matches!(kind, "input" | "select" | "switch") {
        return Err(ParseError(format!("unknown argument type {kind}")));
    }
    let mut options = vec![];
    let mut typed = None;
    let mut tag: Option<String> = None;
    let mut desc: Option<String> = None;
    // Loon `[Argument]` 规范中位置参数均写在 `tag=` / `desc=` 之前；未加引号的 `tag=` / `desc=`
    // 文案内部若含逗号，后续非 `key=value` 词段应续接到当前文本属性，而非误作枚举值。
    let mut active_text_attr: Option<&str> = None;
    for p in &parts[1..] {
        let trimmed = p.trim();
        let attr = (!trimmed.starts_with(['"', '\'', '`']))
            .then(|| trimmed.split_once('='))
            .flatten()
            .filter(|(k, _)| {
                let k = k.trim();
                !k.is_empty()
                    && k.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            });
        if let Some((k, v)) = attr {
            let k_low = k.trim().to_ascii_lowercase();
            let v = v.trim();
            match k_low.as_str() {
                "type" => {
                    active_text_attr = None;
                    typed = Some(unquote(v)?.trim().to_ascii_lowercase());
                }
                "tag" => {
                    active_text_attr = Some("tag");
                    tag = Some(unquote(v)?);
                }
                "desc" => {
                    active_text_attr = Some("desc");
                    desc = Some(unquote(v)?);
                }
                _ => {
                    active_text_attr = None;
                }
            }
        } else if active_text_attr == Some("desc") {
            if let Some(d) = desc.as_mut() {
                d.push_str(", ");
                d.push_str(trimmed);
            }
        } else if active_text_attr == Some("tag") {
            if let Some(t) = tag.as_mut() {
                t.push_str(", ");
                t.push_str(trimmed);
            }
        } else {
            options.push(unquote(trimmed)?);
        }
    }
    let value_type = typed
        .as_deref()
        .unwrap_or(if kind == "switch" { "boolean" } else { "string" });
    if !matches!(value_type, "string" | "number" | "boolean") {
        return Err(ParseError(format!(
            "unknown argument value type {value_type}"
        )));
    }
    if (kind == "switch") != (value_type == "boolean") {
        return Err(ParseError(format!(
            "argument control {kind} cannot use type {value_type}"
        )));
    }
    for value in &mut options {
        let valid = match value_type {
            "number" => value.parse::<f64>().is_ok_and(|n| n.is_finite()),
            "boolean" => match value.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => {
                    *value = "true".into();
                    true
                }
                "false" | "0" => {
                    *value = "false".into();
                    true
                }
                _ => false,
            },
            _ => true,
        };
        if !valid {
            return Err(ParseError(format!(
                "argument value does not match type {value_type}"
            )));
        }
    }
    let default = options
        .first()
        .cloned()
        .or_else(|| (kind == "switch").then(|| "false".into()));
    Ok(ArgumentDef {
        name: name.trim().into(),
        kind: kind.into(),
        default,
        options,
        typed,
        tag,
        desc,
        raw: raw.into(),
        source,
    })
}
/// 按最外层分隔符切分，字符串、数组和括号内的分隔符保持原样。
/// 拆开 Script-Hub 转换地址 `http://script.hub/file/_start_/<原地址>/_end_/<文件名>?type=…`，
/// 返回原地址和由 `type` 推出的格式。Oryn 自己解析 Surge / Loon / Egern，不需要转换服务。
pub fn script_hub_source(url: &str) -> Option<(String, Option<ModuleFormat>)> {
    let bytes = url.as_bytes();
    let rest = if bytes.len() >= 18 && bytes[..18].eq_ignore_ascii_case(b"http://script.hub/") {
        &url[18..]
    } else if bytes.len() >= 19 && bytes[..19].eq_ignore_ascii_case(b"https://script.hub/") {
        &url[19..]
    } else {
        return None;
    };
    let (inner, tail) = rest.strip_prefix("file/_start_/")?.split_once("/_end_/")?;
    let ib = inner.as_bytes();
    if !(ib.len() >= 8 && ib[..8].eq_ignore_ascii_case(b"https://"))
        && !(ib.len() >= 7 && ib[..7].eq_ignore_ascii_case(b"http://"))
    {
        return None;
    }
    let format = tail
        .split_once('?')
        .map_or("", |(_, q)| q)
        .split('&')
        .find_map(|kv| kv.strip_prefix("type="))
        .and_then(|t| match t.to_ascii_lowercase().as_str() {
            "loon-plugin" => Some(ModuleFormat::Loon),
            "surge-module" => Some(ModuleFormat::Surge),
            "egern-module" | "egern" => Some(ModuleFormat::Egern),
            _ => None,
        });
    Some((inner.to_owned(), format))
}

/// 规则与模块用的正则引擎（`regex-automata` 的 meta 引擎）。
pub type CompactRegex = regex_automata::meta::Regex;

/// 模块引用的脚本 / 数据文件（路径 → 内容）。内容用 `Arc` 共享：编译出的脚本直接引用同一块
/// 内存，配置 `clone()` 也不复制。
pub type Resources = BTreeMap<String, std::sync::Arc<[u8]>>;

/// 编译规则 / 模块正则：`\d` / `\w` 按 ASCII（[`regex_ascii_classes`]），并关闭 onepass DFA。
///
/// meta 引擎对锚定（`^` 开头）的正则默认额外建一张 onepass DFA，`(?i)` 的普通 URL 正则单条
/// 就有 100 KiB 以上，而模块里的 URL 正则几乎都是锚定的；关闭后约 15 KiB，判断是否命中仍走
/// 懒 DFA，捕获组改由回溯器 / PikeVM 计算（URL 很短，差别可忽略）。`regex::Regex` 不提供这个开关。
pub fn compile_regex(pattern: &str) -> Result<CompactRegex, Box<regex_automata::meta::BuildError>> {
    regex_automata::meta::Builder::new()
        .configure(regex_automata::meta::Config::new().onepass(false))
        .build(&regex_ascii_classes(pattern))
        .map_err(Box::new)
}

/// 把正则里的 `\d` / `\D` / `\w` / `\W` 换成 ASCII 字符类。
///
/// 模块（JavaScript 语义）与 Clash（Go RE2）里这几个类本来就只匹配 ASCII；Rust `regex` 默认按
/// Unicode 处理，Unicode `\w` 有几百个区间，`\w{32}` 这类写法单条就编出 1.7 MiB 的自动机
/// （实测 37 个常见去广告模块合计约 20 MiB），在 Extension 的内存预算里放不下。
/// 字符类内的 `\D` / `\W` 无法展开为区间，保持原样。没有需要替换的内容时不分配。
pub fn regex_ascii_classes(pattern: &str) -> std::borrow::Cow<'_, str> {
    if !pattern.contains(['\\']) {
        return pattern.into();
    }
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut changed = false;
    let mut chars = pattern.chars();
    // 字符类嵌套深度（`[...]`、`[[:alpha:]]`、`[a-z&&[^c]]`）；
    // `class_start` 表示刚进入字符类（或刚经过前导 `^`），此时的 `]` 是字面量。
    let mut class_depth = 0usize;
    let mut class_start = false;
    let mut class_negated = false;
    while let Some(c) = chars.next() {
        let in_class = class_depth > 0;
        if c == '\\' {
            let Some(n) = chars.next() else {
                out.push(c);
                break;
            };
            let replacement = match (in_class, n) {
                (false, 'd') => Some("[0-9]"),
                (false, 'D') => Some("[^0-9]"),
                (false, 'w') => Some("[0-9A-Za-z_]"),
                (false, 'W') => Some("[^0-9A-Za-z_]"),
                (true, 'd') => Some("0-9"),
                (true, 'w') => Some("0-9A-Za-z_"),
                _ => None,
            };
            match replacement {
                Some(r) => {
                    out.push_str(r);
                    changed = true;
                }
                None => {
                    out.push(c);
                    out.push(n);
                }
            }
            class_start = false;
            continue;
        }
        out.push(c);
        if in_class {
            if c == '^' && class_start && !class_negated {
                class_negated = true;
                continue;
            }
            if c == '[' {
                class_depth += 1;
                class_start = true;
                class_negated = false;
                continue;
            }
            if c == ']' && !class_start {
                class_depth -= 1;
                class_negated = false;
            }
            class_start = false;
        } else if c == '[' {
            class_depth = 1;
            class_start = true;
            class_negated = false;
        }
    }
    if changed {
        out.into()
    } else {
        pattern.into()
    }
}

/// 规则策略为拒绝类时，返回 HTTP 检查用的状态码与空响应种类（`""` / `drop` / `dict` / `array` / `img`）。
pub fn reject_status(policy: &str) -> Option<(u16, &'static str)> {
    match policy.trim().to_ascii_uppercase().as_str() {
        "REJECT" | "REJECT-NO-DROP" => Some((404, "")),
        "REJECT-DROP" => Some((0, "drop")),
        "REJECT-200" => Some((200, "")),
        "REJECT-TINYGIF" | "REJECT-IMG" => Some((200, "img")),
        "REJECT-DICT" => Some((200, "dict")),
        "REJECT-ARRAY" => Some((200, "array")),
        "REJECT-VIDEO" => Some((200, "video")),
        _ => None,
    }
}

pub fn split_top(text: &str, separator: char) -> Result<Vec<&str>, ParseError> {
    let mut quote = None;
    let mut escape = false;
    let mut depth = 0usize;
    let mut start = 0;
    let mut out = vec![];
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if let Some(q) = quote {
            if q == '`' {
                if c == q {
                    if chars.peek().is_some_and(|(_, c)| *c == q) {
                        chars.next();
                    } else {
                        quote = None;
                    }
                }
            } else if escape {
                escape = false;
            } else if c == '\\' && q == '"' {
                escape = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if c == '\\' {
            // 引号外的反斜杠转义（如正则里的 `\(`、`\[`、`\{`、`\"`）不改变括号深度、引号状态或触发切分。
            chars.next();
            continue;
        }
        if matches!(c, '\'' | '"' | '`') {
            // 引号仅在词段开头或 `=` / `:` / 括号之后开启引号模式，避免未加引号的 JSON 正则（如 `offset_ms":\d+`）
            // 中的字面引号吞掉后方的空格分隔符。
            let before = text[start..i].trim_end();
            let at_boundary = before.is_empty() || before.ends_with(['=', '(', '[', '{', ':']);
            if at_boundary {
                quote = Some(c);
                continue;
            }
        }
        if matches!(c, '(' | '[' | '{') {
            depth += 1;
        } else if matches!(c, ')' | ']' | '}') {
            depth = depth.saturating_sub(1);
        }
        if depth == 0 && (c == separator || separator == ' ' && c.is_whitespace()) {
            let s = text[start..i].trim();
            if !s.is_empty() {
                out.push(s)
            }
            start = i + c.len_utf8();
        }
    }
    if quote.is_some() {
        return Err(ParseError("unterminated quoted value".into()));
    }
    if !text[start..].trim().is_empty() {
        out.push(text[start..].trim())
    }
    Ok(out)
}
pub fn unquote(text: &str) -> Result<String, ParseError> {
    if text.len() >= 2 && text.starts_with('\'') && text.ends_with('\'') {
        return Ok(text[1..text.len() - 1].to_string());
    }
    if text.len() >= 2 && text.starts_with('`') && text.ends_with('`') {
        return Ok(text[1..text.len() - 1].replace("``", "`"));
    }
    if text.len() >= 2 && text.starts_with('"') && text.ends_with('"') {
        let mut out = String::new();
        let mut chars = text[1..text.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            let n = chars
                .next()
                .ok_or_else(|| ParseError("trailing string escape".into()))?;
            match n {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                x => {
                    out.push('\\');
                    out.push(x);
                }
            }
        }
        return Ok(out);
    }
    Ok(text.to_owned())
}
/// 当占位符本身已被成对引号包围（`"{{{name}}}"` 或 `'{{{name}}}'`）且调用方传入的覆盖值
/// 自身也由同一种引号完整包裹（例如从 Surge `[Module]` `argument=K="a,b"` 导入时未去引号），
/// 剥除这一层多余的外层引号，避免展开为 `""a,b""` 破坏后续选项切分与 `$argument` 解析。
pub(crate) fn unwrap_redundant_quotes(value: &str, delim: char) -> Option<String> {
    if value.len() < 2 || !value.starts_with(delim) || !value.ends_with(delim) {
        return None;
    }
    let inner = &value[1..value.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        if delim == '\'' {
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    return None;
                }
            } else {
                out.push(c);
            }
            continue;
        }
        if c == '\\' {
            let n = chars.next()?;
            match n {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '\\' => out.push('\\'),
                x if x == delim => out.push(x),
                x => {
                    out.push('\\');
                    out.push(x);
                }
            }
            continue;
        }
        if c == delim {
            return None;
        }
        out.push(c);
    }
    Some(out)
}

pub(crate) fn substitute_placeholder_value<'a>(
    out: &str,
    after: &str,
    value: &'a str,
    is_override: bool,
) -> std::borrow::Cow<'a, str> {
    if is_override {
        for delim in ['"', '\''] {
            if out.ends_with(delim) && after.starts_with(delim) {
                if let Some(unwrapped) = unwrap_redundant_quotes(value, delim) {
                    return std::borrow::Cow::Owned(unwrapped);
                }
            }
        }
    }
    std::borrow::Cow::Borrowed(value)
}

/// 参数替换结果；`warnings` 是不影响加载、但用户应当知道的问题。
#[derive(Debug, Clone)]
pub struct Bound {
    pub text: String,
    pub warnings: Vec<String>,
}
/// Surge 参数按文本契约只替换一次；禁止参数注入新 section 或新行。
pub fn bind_surge(text: &str, args: &[(String, String)]) -> Result<String, ParseError> {
    bind(text, ModuleFormat::Surge, args).map(|b| b.text)
}
pub(crate) type BindValues = BTreeMap<String, (Option<String>, bool)>;

pub(crate) fn prepare_bind_values(
    ir: &ModuleIR,
    args: &[(String, String)],
) -> (BindValues, Vec<String>) {
    let mut warnings = Vec::new();
    for (k, _) in args {
        if !ir.arguments.iter().any(|a| &a.name == k) {
            warnings.push(format!("argument {k} is not declared by the module; ignored"));
        }
    }
    let values = ir
        .arguments
        .iter()
        .map(|a| {
            let v = match args.iter().find(|(k, _)| k == &a.name) {
                Some((_, v)) => (Some(v.clone()), true),
                None => (a.default.clone(), false),
            };
            (a.name.clone(), v)
        })
        .collect();
    (values, warnings)
}

pub(crate) fn push_bounded(out: &mut String, s: &str) -> Result<(), ParseError> {
    if out.len().saturating_add(s.len()) > MAX_MODULE_BYTES {
        return Err(ParseError("expanded module too large".into()));
    }
    out.push_str(s);
    Ok(())
}

pub(crate) fn expand_line_placeholders(
    active: &str,
    suffix: &str,
    values: &BindValues,
    allow_undeclared: bool,
    empty: &mut std::collections::BTreeSet<String>,
    warnings: &mut Vec<String>,
    out: &mut String,
) -> Result<(), ParseError> {
    let mut rest = active;
    while let Some(i) = rest.find("{{{") {
        push_bounded(out, &rest[..i])?;
        rest = &rest[i + 3..];
        let Some(end) = rest.find("}}}") else {
            return Err(ParseError("unterminated module argument".into()));
        };
        let name = &rest[..end];
        let (value, is_override) = match values.get(name) {
            Some((v, is_override)) => (v, *is_override),
            None if allow_undeclared => {
                warnings.push(format!(
                    "placeholder {{{{{{{name}}}}}}} has no [Argument]; left as is"
                ));
                push_bounded(out, "{{{")?;
                push_bounded(out, name)?;
                push_bounded(out, "}}}")?;
                rest = &rest[end + 3..];
                continue;
            }
            None => return Err(ParseError(format!("undeclared argument {name}"))),
        };
        let value = match value {
            Some(v) => v.as_str(),
            None => {
                if empty.insert(name.to_owned()) {
                    warnings.push(format!(
                        "argument {name} has no value or default; replaced with empty text"
                    ));
                }
                ""
            }
        };
        let after = &rest[end + 3..];
        let substituted = substitute_placeholder_value(out, after, value, is_override);
        if substituted.contains(['\r', '\n']) {
            return Err(ParseError("argument must not contain line breaks".into()));
        }
        push_bounded(out, &substituted)?;
        rest = after;
    }
    push_bounded(out, rest)?;
    push_bounded(out, suffix)
}

/// 按模块声明的参数替换 `{{{name}}}`。Surge 中未声明的占位符是错误；Loon 插件（社区转换器
/// 生成的 `{{{key}}}`）只替换 `[Argument]` 声明过的名字，其余原样保留并告警。
pub fn bind(
    text: &str,
    format: ModuleFormat,
    args: &[(String, String)],
) -> Result<Bound, ParseError> {
    if format == ModuleFormat::Egern || egern::is_egern_yaml(text) {
        return egern::bind_yaml(text, args);
    }
    let ir = parse(text, Some(format))?;
    if let Some(warning) = ir.warnings.iter().find(|w| w.contains("invalid argument declaration:")) {
        return Err(ParseError(warning.clone()));
    }
    let (values, mut warnings) = prepare_bind_values(&ir, args);
    let mut out = String::with_capacity(text.len().min(MAX_MODULE_BYTES));
    let mut empty = std::collections::BTreeSet::new();
    let mut in_block_comment = false;
    // 与解析器使用同一注释边界；保留注释和换行，但不展开其中的示例。
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if skip_block_comment(trimmed.trim_end(), &mut in_block_comment)
            || trimmed.starts_with(['#', ';'])
            || trimmed.starts_with("//")
        {
            push_bounded(&mut out, line)?;
            continue;
        }
        let active = without_comment(line.trim_end_matches(['\r', '\n']));
        let suffix = &line[active.len()..];
        expand_line_placeholders(
            active,
            suffix,
            &values,
            format == ModuleFormat::Loon,
            &mut empty,
            &mut warnings,
            &mut out,
        )?;
    }
    Ok(Bound { text: out, warnings })
}

/// Surge 的行尾注释必须在引号外且之前有空白；URL 中的 // 不会被截断。
fn without_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escape = false;
    let mut prev_space = false;
    let mut prev_ch: Option<char> = None;
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if c == '\\' && q == '"' {
                escape = true;
            } else if c == q {
                quote = None;
            }
            prev_ch = Some(c);
            continue;
        }
        if c == '\\' {
            // 引号外的转义（如未转义 JSON 内部的 `\"`）不改变引号奇偶性。
            chars.next();
            prev_space = false;
            prev_ch = None;
            continue;
        }
        if matches!(c, '"' | '\'' | '`')
            && (prev_space || matches!(prev_ch, None | Some('=' | '(' | '[' | '{' | ':' | ',')))
        {
            quote = Some(c);
            prev_space = false;
            prev_ch = Some(c);
            continue;
        }
        if prev_space && (c == '#' || c == ';' || line[i..].starts_with("//")) {
            return line[..i].trim_end();
        }
        prev_space = c.is_whitespace();
        prev_ch = Some(c);
    }
    line
}

pub mod requirements;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn argument_declarations_are_checked() {
        for declaration in ["p =", "p = input,abc,type=unknown", "p = input,true,type=number",
            "p = switch,123,type=boolean", "p = switch,true,type=string", "p = input,NaN,type=number"] {
            let text = format!("[Argument]\n{declaration}\n");
            let ir = parse(&text, Some(ModuleFormat::Loon)).unwrap();
            assert!(ir.arguments.is_empty(), "{declaration}");
            assert!(ir.warnings[0].contains("module:2: invalid argument declaration:"));
            assert!(bind(&text, ModuleFormat::Loon, &[]).is_err());
        }
        let ir = parse("[Argument]\np = input,12,type=NUMBER\nb = switch,true,type=BoOlEaN\ns = select,a,b,type=STRING\n", None).unwrap();
        assert!(ir.warnings.is_empty());
        assert_eq!(ir.arguments[0].typed.as_deref(), Some("number"));
        assert_eq!(ir.arguments[1].typed.as_deref(), Some("boolean"));
        assert_eq!(ir.arguments[2].typed.as_deref(), Some("string"));
    }

    #[test]
    fn comment_placeholders_are_not_bound() {
        let text = "#!desc={{{unused}}}\n# {{{unterminated\n; {{{unused}}}\n// {{{unused}}}\n[Rule]\nDOMAIN,a.test,{{{p}}} # {{{unused}}}\n";
        let text = format!("#!arguments=p:DIRECT\n{text}");
        let bound = bind_surge(&text, &[]).unwrap();
        assert!(bound.contains("DOMAIN,a.test,DIRECT # {{{unused}}}"));
        assert!(bound.contains("# {{{unterminated"));
        assert!(bind_surge("[Rule]\nDOMAIN,a.test,{{{missing}}}\n", &[]).is_err());
    }

    #[test]
    fn loon_argument_tag_and_desc() {
        let ir = parse(
            "#!name=Weather\n[Argument]\nsource = select,\"ColorfulClouds\",\"WeatherKit\",tag=[天气]数据源,desc=使用选定的数据源\nlog = switch,true,tag=日志\n",
            None,
        )
        .unwrap();
        assert_eq!(ir.format, ModuleFormat::Loon);
        let a = &ir.arguments[0];
        assert_eq!(a.options, ["ColorfulClouds", "WeatherKit"]);
        assert_eq!(a.default.as_deref(), Some("ColorfulClouds"));
        assert_eq!(a.tag.as_deref(), Some("[天气]数据源"));
        assert_eq!(a.desc.as_deref(), Some("使用选定的数据源"));
        assert_eq!(ir.arguments[1].default.as_deref(), Some("true"));
        assert_eq!(ir.arguments[1].desc, None);
    }

    #[test]
    fn loon_select_options_may_contain_equals() {
        let ir = parse(
            "#!loon_version=3.2.4\n[Argument]\nep = select,\"https://a.test/?k=v\",\"b\",tag=Endpoint\n",
            None,
        )
        .unwrap();
        let a = &ir.arguments[0];
        assert_eq!(a.options, ["https://a.test/?k=v", "b"]);
        assert_eq!(a.default.as_deref(), Some("https://a.test/?k=v"));
        assert_eq!(a.tag.as_deref(), Some("Endpoint"));
    }

    #[test]
    fn regex_perl_classes_become_ascii() {
        let t = |p: &str| regex_ascii_classes(p).into_owned();
        assert_eq!(t(r"^http:\/\/\w{32}\.a\.com"), r"^http:\/\/[0-9A-Za-z_]{32}\.a\.com");
        assert_eq!(t(r"id=\d+&x=\D"), r"id=[0-9]+&x=[^0-9]");
        assert_eq!(t(r"[\w.-]+\W"), r"[0-9A-Za-z_.-]+[^0-9A-Za-z_]");
        assert_eq!(t(r"[\d]"), "[0-9]");
        // 转义的反斜杠、字符类里的 `]` 与 `^`、其他转义保持原样
        assert_eq!(t(r"a\\w"), r"a\\w");
        assert_eq!(t(r"[]\w]\s\."), r"[]0-9A-Za-z_]\s\.");
        assert_eq!(t(r"[^\w]"), r"[^0-9A-Za-z_]");
        assert_eq!(t(r"[\W]"), r"[\W]");
        assert!(matches!(regex_ascii_classes(r"^https://a\.com/"), std::borrow::Cow::Borrowed(_)));
    }

    #[test]
    fn script_hub_urls_unwrap_to_source() {
        assert_eq!(
            script_hub_source("http://script.hub/file/_start_/https://a.test/x/Y.plugin/_end_/Y.sgmodule?type=loon-plugin&target=surge-module&del=true"),
            Some(("https://a.test/x/Y.plugin".into(), Some(ModuleFormat::Loon)))
        );
        assert_eq!(
            script_hub_source("http://script.hub/file/_start_/https://a.test/中文.sgmodule/_end_/中文.sgmodule?type=surge-module"),
            Some(("https://a.test/中文.sgmodule".into(), Some(ModuleFormat::Surge)))
        );
        assert_eq!(script_hub_source("https://a.test/file/_start_/x/_end_/y"), None);
    }

    #[test]
    fn surge_quoted_argument_defaults_are_unquoted() {
        let text = "#!name = Quoted\n#!arguments = Tab:\"1,2\",Switch:true,Policy:PROXY\n[Script]\ns = type=http-request, pattern=^https://a.test, script-path=s.js, argument=Tab=\"{{{Tab}}}\"&Switch=\"{{{Switch}}}\"\n[Rule]\nDOMAIN,a.test,{{{Policy}}}\n";
        let ir = parse(text, None).unwrap();
        assert_eq!(ir.meta.name.as_deref(), Some("Quoted"));
        assert_eq!(ir.arguments[0].default.as_deref(), Some("1,2"));
        let bound = bind_surge(text, &[("Policy".into(), "Media".into())]).unwrap();
        assert_eq!(parse(text, None).unwrap().arguments[0].source.line, 2);
        assert!(bound.contains("argument=Tab=\"1,2\"&Switch=\"true\""));
        assert!(bound.contains("DOMAIN,a.test,Media"));
    }

    #[test]
    fn loon_placeholders_bind_declared_arguments() {
        let text = "#!name=L\n[Argument]\npolicy = select,\"DIRECT\",\"PROXY\",tag=策略\n[Rule]\nDOMAIN,a.test,{{{policy}}}\nDOMAIN,b.test,{{{other}}}\n";
        let b = bind(text, ModuleFormat::Loon, &[("policy".into(), "PROXY".into()), ("nope".into(), "x".into())]).unwrap();
        assert!(b.text.contains("DOMAIN,a.test,PROXY"));
        assert!(b.text.contains("DOMAIN,b.test,{{{other}}}"));
        assert_eq!(b.warnings.len(), 2, "{:?}", b.warnings);
    }
    #[test]
    fn surge_argument_without_value_warns() {
        let text = "#!name=S\n#!arguments=P\n[Rule]\nDOMAIN,a.test,{{{P}}}\n";
        let b = bind(text, ModuleFormat::Surge, &[]).unwrap();
        assert!(b.text.contains("DOMAIN,a.test,\n"));
        assert_eq!(b.warnings.len(), 1);
    }

    #[test]
    fn detect_format_recognizes_loon_without_rewrite_or_loon_version() {
        let plugin = "\
#!name = Inline Loon
#!openurl = https://example.com
[Script]
http-response ^https://a\\.test/ script-path=a.js, requires-body=true, enabled=true, tag=t
[MITM]
hostname = a.test
";
        assert_eq!(detect_format(plugin), ModuleFormat::Loon);
        let converted_surge = "\
#!name = Converted
#!date = 2026-01-01
[Script]
s = type=http-response, pattern=^https://a\\.test/, script-path=a.js, enable=true
[MITM]
hostname = %APPEND% a.test
";
        assert_eq!(detect_format(converted_surge), ModuleFormat::Surge);
        // 转换器把 Loon `#!loon_version` 保留进 Surge 模块，但正文含 `[Map Local]` / `%APPEND%` / `name = type=`
        let surge_with_loon_header = "\
#!name = Converted Surge
#!loon_version = 3.2.4
[Map Local]
^https://ad\\.test/ data-type=text data=\"{}\"
[MITM]
hostname = %APPEND% ad.test
";
        assert_eq!(detect_format(surge_with_loon_header), ModuleFormat::Surge);
        // Surge 3 位置式 `[Script]` 搭配 `[URL Rewrite]` 仍判为 Surge
        let surge3 = "\
#!name = Surge 3 Legacy
#!system = ios
[URL Rewrite]
^https://ad\\.test/ - reject
[Script]
http-request ^https://api\\.test/ max-size=0,script-path=a.js
";
        assert_eq!(detect_format(surge3), ModuleFormat::Surge);
    }

    #[test]
    fn split_top_escapes_without_comment_and_loon_argument_tag_commas() {
        // 引号外的 `\(` 不增加括号深度，避免把后续 `, script-path=...` 吞进 pattern
        let parts = split_top(
            r"type=http-response, pattern=^https://a\.test/\?x=\(next, script-path=a.js",
            ',',
        )
        .unwrap();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2], "script-path=a.js");

        // 词段中间的引号（如未加引号 JSON 正则）不开启引号模式
        let body_parts = split_top(r#"offset_ms":\d+ offset_ms":0"#, ' ').unwrap();
        assert_eq!(body_parts, [r#"offset_ms":\d+"#, r#"offset_ms":0"#]);

        // 未转义 JSON 内含 `\"` 时，行尾 `//!REQUIREMENT` 仍正确剥离
        let stripped = without_comment(
            r#"^https://a\.test/ data="{"ext":"{\"k\":\"v\"}"}" status-code=200 //!REQUIREMENT "'YES' != 'NO'""#,
        );
        assert!(stripped.ends_with("status-code=200"), "{stripped}");

        // Loon `[Argument]` 中未加引号的 `tag=` 与 `desc=` 含逗号时续接到对应文本属性
        let ir = parse(
            "/* block\ncomment */\n[Argument]\nflag = switch, true, false, tag = A, B, C-开关, desc = 说明1, 说明2\n",
            Some(ModuleFormat::Loon),
        )
        .unwrap();
        assert!(ir.warnings.is_empty(), "{:?}", ir.warnings);
        assert_eq!(ir.arguments.len(), 1);
        assert_eq!(ir.arguments[0].default.as_deref(), Some("true"));
        assert_eq!(ir.arguments[0].tag.as_deref(), Some("A, B, C-开关"));
        assert_eq!(ir.arguments[0].desc.as_deref(), Some("说明1, 说明2"));

        // Surge 外层引号包裹的 `#!arguments="K1:V1,K2:V2"`
        let ir = parse("#!arguments=\"K1:V1,K2:V2\"\n[Rule]\nDOMAIN,a.test,{{{K1}}}\n", None).unwrap();
        assert_eq!(ir.arguments.len(), 2);
        assert_eq!(ir.arguments[0].name, "K1");
        assert_eq!(ir.arguments[0].default.as_deref(), Some("V1"));
        assert_eq!(ir.arguments[1].name, "K2");
        assert_eq!(ir.arguments[1].default.as_deref(), Some("V2"));
    }

    #[test]
    fn bind_unwraps_redundant_quotes_inside_quoted_placeholders() {
        let src = concat!(
            "#!arguments = Tabs:\"1,2,3\",Raw:x,Flag:true\n",
            "[Script]\n",
            "s = type=http-response, pattern=^https://a\\.test/, script-path=s.js, ",
            "argument=Tabs=\"{{{Tabs}}}\"&Raw={{{Raw}}}&Flag=\"{{{Flag}}}\"\n",
        );
        let bound = bind(
            src,
            ModuleFormat::Surge,
            &[
                ("Tabs".into(), "\"1,2,3,4\"".into()),
                ("Raw".into(), "\"keep,quotes\"".into()),
                ("Flag".into(), "\"false\"".into()),
            ],
        )
        .unwrap();
        assert!(
            bound
                .text
                .contains("argument=Tabs=\"1,2,3,4\"&Raw=\"keep,quotes\"&Flag=\"false\""),
            "{}",
            bound.text
        );
        // 含内部未转义引号的复合串不应被错误剥离
        assert_eq!(unwrap_redundant_quotes("\"a\"&\"b\"", '"'), None);
        assert_eq!(
            unwrap_redundant_quotes("\"a,b\"", '"').as_deref(),
            Some("a,b")
        );
    }

    #[test]
    fn hardening_regressions_bom_block_comment_expansion_cap_and_classes() {
        // 1. 嵌套字符类不破坏 `\d`/`\w` 展开
        assert_eq!(regex_ascii_classes(r"[[:alpha:]\d]\w"), r"[[:alpha:]0-9][0-9A-Za-z_]");
        assert_eq!(regex_ascii_classes(r"[a-z&&[^0-9]]\d"), r"[a-z&&[^0-9]][0-9]");

        // 2. script_hub_source 支持非 ASCII 与大写 scheme
        assert_eq!(
            script_hub_source("http://script.hub/中文"),
            None
        );
        assert_eq!(
            script_hub_source("HTTPS://SCRIPT.HUB/file/_start_/HTTPS://a.test/x/_end_/x?type=egern"),
            Some(("HTTPS://a.test/x".into(), Some(ModuleFormat::Egern)))
        );

        // 3. BOM 开头 + 块注释内的占位符在 bind 中被跳过
        let text = "\u{feff}#!name=B\n#!arguments=P:DIRECT\n/* docs {{{MISSING}}} */\n[Rule]\nDOMAIN,a.test,{{{P}}}\n";
        assert_eq!(detect_format(text), ModuleFormat::Surge);
        let bound = bind(text, ModuleFormat::Surge, &[]).unwrap();
        assert!(bound.text.contains("DOMAIN,a.test,DIRECT"));
        assert!(bound.text.contains("{{{MISSING}}}"));

        // 4. 展开体积上限在循环内即阻断（避免 OOM）
        let mut bomb = String::from("#!arguments=X:a\n[Rule]\n");
        for _ in 0..200 {
            bomb.push_str("{{{X}}}");
        }
        let big_val = "z".repeat(30_000);
        assert!(bind(&bomb, ModuleFormat::Surge, &[("X".into(), big_val)]).is_err());

        // 5. requirements 支持带数字的大写变量名
        let env = BTreeMap::from([("CORE_VERSION".into(), "20".into())]);
        assert!(requirements::evaluate("CORE_V2 = 1", &env).is_err());
    }
}
