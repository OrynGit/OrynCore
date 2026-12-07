//! Egern YAML 模块解析与参数绑定，转换为统一的 [`ModuleIR`]（[`ModuleFormat::Egern`]）。
use crate::{
    ArgumentDef, Bound, ModuleFormat, ModuleIR, ModuleSource, ParseError, RewriteRule, ScriptDecl,
    MAX_MODULE_BYTES,
};
use std::collections::{BTreeMap, BTreeSet};
use yaml_rust2::{Yaml, YamlLoader};

const MAX_RULE_DEPTH: usize = 8;

const SUPPORTED_TOP_LEVEL_KEYS: &[&str] = &[
    "name",
    "description",
    "author",
    "homepage",
    "icon",
    "open_url",
    "manual",
    "tag",
    "category",
    "version",
    "date",
    "url",
    "auto_update",
    "compat_arguments",
    "compat_arguments_desc",
    "compat_arguments_schema",
    "env_schema",
    "mitm",
    "rules",
    "hosts",
    "dns",
    "http_engine_hosts",
    "real_ip_domains",
    "rewrites",
    "body_rewrites",
    "url_rewrites",
    "header_rewrites",
    "map_locals",
    "scriptings",
];

const EXTRA_YAML_DETECT_KEYS: &[&str] = &[
    "rule_sets",
    "dns_rewrites",
    "widgets",
    "bypass_tunnel_proxy",
];

/// 判断文本是否为 Egern YAML 模块（与 Surge / Loon INI 区分）。
///
/// 部分 Egern YAML 顶部会保留 `#!name=...` 注释元数据，但正文不含任何标准 INI `[Section]`，
/// 而是以 Egern YAML 顶层键开头；仅在出现未缩进、块标量外的标准 INI section 时判定为非 YAML。
pub fn is_egern_yaml(text: &str) -> bool {
    let text = text.trim_start_matches('\u{feff}');
    let mut skip_block_indent: Option<usize> = None;
    for raw in text.lines() {
        let trimmed_start = raw.trim_start();
        let indent = raw.len() - trimmed_start.len();
        if let Some(base) = skip_block_indent {
            if !trimmed_start.is_empty() && indent <= base {
                skip_block_indent = None;
            } else {
                continue;
            }
        }
        if !trimmed_start.starts_with('#') {
            if let Some((k, v)) = trimmed_start.split_once(':') {
                let k = k.trim();
                let v = strip_yaml_comment(v).trim();
                if !k.is_empty()
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    && (v.starts_with('|') || v.starts_with('>'))
                {
                    skip_block_indent = Some(indent);
                    continue;
                }
            }
        }
        if raw.starts_with('[') {
            if let Some(sec) = raw.trim_end().strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                let lower = sec.trim().to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "general"
                        | "rule"
                        | "host"
                        | "mitm"
                        | "script"
                        | "rewrite"
                        | "url rewrite"
                        | "header rewrite"
                        | "body rewrite"
                        | "map local"
                        | "argument"
                        | "panel"
                ) {
                    return false;
                }
            }
        }
    }
    let Some(first) = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
    else {
        return false;
    };
    if first == "---" {
        return true;
    }
    first.split_once(':').is_some_and(|(key, value)| {
        let key = key.trim().to_ascii_lowercase();
        let k = key.as_str();
        (SUPPORTED_TOP_LEVEL_KEYS.contains(&k) || EXTRA_YAML_DETECT_KEYS.contains(&k))
            && (value.is_empty() || value.starts_with(char::is_whitespace))
    })
}

/// 把未加引号的 YAML 占位符 `key: {{{arg}}}` 或 `- {{{arg}}}` 临时包成字符串，供未绑定模板解析参数声明。
fn quote_bare_placeholders(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || !line.contains("{{{") {
            out.push_str(line);
            continue;
        }
        let body = line.trim_end_matches(['\r', '\n']);
        let active = strip_yaml_comment(body);
        let trailing = &line[active.len()..];
        let active_trimmed = active.trim_start();
        if let Some((prefix, raw_val)) = active.split_once(':') {
            let ws_len = raw_val.len() - raw_val.trim_start().len();
            let val = raw_val[ws_len..].trim_end();
            if val.starts_with("{{{") && val.ends_with("}}}") {
                out.push_str(prefix);
                out.push(':');
                out.push_str(&raw_val[..ws_len]);
                out.push('"');
                out.push_str(val);
                out.push('"');
                out.push_str(trailing);
                continue;
            }
        } else if let Some(rest) = active_trimmed.strip_prefix("- ") {
            let val = rest.trim();
            if val.starts_with("{{{") && val.ends_with("}}}") {
                let indent = active.len() - active_trimmed.len();
                out.push_str(&active[..indent]);
                out.push_str("- \"");
                out.push_str(val);
                out.push('"');
                out.push_str(trailing);
                continue;
            }
        }
        out.push_str(line);
    }
    out
}

fn load_yaml(text: &str) -> Result<Yaml, ParseError> {
    let clean = text.trim_start_matches('\u{feff}');
    let docs = match YamlLoader::load_from_str(clean) {
        Ok(docs) => docs,
        Err(first_err) if clean.contains("{{{") => {
            YamlLoader::load_from_str(&quote_bare_placeholders(clean))
                .map_err(|_| ParseError(format!("invalid Egern YAML module: {first_err}")))?
        }
        Err(e) => return Err(ParseError(format!("invalid Egern YAML module: {e}"))),
    };
    docs.into_iter()
        .next()
        .ok_or_else(|| ParseError("empty Egern YAML module".into()))
}

fn get<'a>(node: &'a Yaml, key: &str) -> Option<&'a Yaml> {
    let Yaml::Hash(map) = node else { return None };
    map.iter().find_map(|(k, v)| match k {
        Yaml::String(ks) if ks.eq_ignore_ascii_case(key) => Some(v),
        _ => None,
    })
}

fn scalar_str(node: &Yaml) -> Option<String> {
    match node {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        Yaml::Boolean(b) => Some(if *b { "true" } else { "false" }.into()),
        _ => None,
    }
}

fn str_of(node: &Yaml, key: &str) -> Option<String> {
    get(node, key).and_then(scalar_str)
}

fn bool_of(node: &Yaml, key: &str) -> Option<bool> {
    match get(node, key)? {
        Yaml::Boolean(b) => Some(*b),
        Yaml::Integer(i) => match *i {
            1 => Some(true),
            0 => Some(false),
            _ => None,
        },
        Yaml::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn is_disabled(node: &Yaml) -> bool {
    bool_of(node, "disabled") == Some(true)
        || bool_of(node, "enabled") == Some(false)
        || bool_of(node, "enable") == Some(false)
}

fn double_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

/// `[Body Rewrite]` / URL / Header / Map Local 的正则项按空格分词，需避免空格与前导引号破坏分词。
fn safe_body_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    for (i, c) in pattern.chars().enumerate() {
        match c {
            ' ' => out.push_str("\\x20"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '"' if i == 0 => out.push_str("\\x22"),
            '\'' if i == 0 => out.push_str("\\x27"),
            '`' if i == 0 => out.push_str("\\x60"),
            c => out.push(c),
        }
    }
    out
}

/// 去掉 YAML 注释（仅引号外且前置空白的 `#`）。
fn strip_yaml_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escape = false;
    let mut prev_space = true;
    for (i, c) in line.char_indices() {
        if let Some(q) = quote {
            if escape {
                escape = false;
            } else if c == '\\' && q == '"' {
                escape = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if matches!(c, '"' | '\'') {
            quote = Some(c);
            prev_space = false;
            continue;
        }
        if prev_space && c == '#' {
            return line[..i].trim_end();
        }
        prev_space = c.is_whitespace();
    }
    line
}

pub fn bind_yaml(text: &str, args: &[(String, String)]) -> Result<Bound, ParseError> {
    let ir = parse_yaml(text, "module")?;
    let (values, mut warnings) = crate::prepare_bind_values(&ir, args);
    let mut out = String::with_capacity(text.len().min(MAX_MODULE_BYTES));
    let mut empty = BTreeSet::new();
    let mut skip_block_indent: Option<usize> = None;
    for line in text.split_inclusive('\n') {
        let trimmed_start = line.trim_start();
        let indent = line.len() - trimmed_start.len();
        if let Some(base) = skip_block_indent {
            if !trimmed_start.is_empty() && !trimmed_start.starts_with('#') && indent <= base {
                skip_block_indent = None;
            } else {
                crate::push_bounded(&mut out, line)?;
                continue;
            }
        }
        if trimmed_start.starts_with('#') {
            crate::push_bounded(&mut out, line)?;
            continue;
        }
        if let Some((k, v)) = trimmed_start.split_once(':') {
            let k = k.trim();
            let v = strip_yaml_comment(v).trim();
            if matches!(k, "compat_arguments_desc" | "description" | "manual")
                && (v.starts_with('|') || v.starts_with('>'))
            {
                skip_block_indent = Some(indent);
                crate::push_bounded(&mut out, line)?;
                continue;
            }
        }
        let body = line.trim_end_matches(['\r', '\n']);
        let active = strip_yaml_comment(body);
        let suffix = &line[active.len()..];
        crate::expand_line_placeholders(
            active,
            suffix,
            &values,
            false,
            &mut empty,
            &mut warnings,
            &mut out,
        )?;
    }
    Ok(Bound { text: out, warnings })
}

pub fn parse_yaml(text: &str, name: &str) -> Result<ModuleIR, ParseError> {
    let root = load_yaml(text)?;
    let Yaml::Hash(top) = &root else {
        return Err(ParseError("Egern YAML module root must be a mapping".into()));
    };
    let mut out = ModuleIR {
        format: ModuleFormat::Egern,
        meta: Default::default(),
        arguments: Vec::new(),
        general: Vec::new(),
        rules: Vec::new(),
        hosts: Vec::new(),
        rewrites: Vec::new(),
        scripts: Vec::new(),
        mitm: Vec::new(),
        raw_sections: Default::default(),
        warnings: Vec::new(),
    };
    let src = |line: usize| ModuleSource {
        name: name.into(),
        line,
    };

    // 兼容顶部保留 `#!name=...` 等注释元数据的 Egern YAML 文件。
    for raw in text.trim_start_matches('\u{feff}').lines() {
        let s = raw.trim();
        if let Some(meta) = s.strip_prefix("#!") {
            if let Some((k, v)) = meta.split_once('=') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim().to_owned();
                out.meta.raw.entry(k.clone()).or_insert_with(|| v.clone());
                match k.as_str() {
                    "name" => out.meta.name.get_or_insert(v),
                    "desc" => out.meta.description.get_or_insert(v),
                    "author" => out.meta.author.get_or_insert(v),
                    "homepage" => out.meta.homepage.get_or_insert(v),
                    "icon" => out.meta.icon.get_or_insert(v),
                    _ => continue,
                };
            }
        } else if !s.is_empty() && !s.starts_with('#') {
            break;
        }
    }

    if let Some(v) = str_of(&root, "name") {
        out.meta.name = Some(v);
    }
    if let Some(v) = str_of(&root, "description") {
        out.meta.description = Some(v);
    }
    if let Some(v) = str_of(&root, "author") {
        out.meta.author = Some(v);
    }
    if let Some(v) = str_of(&root, "homepage") {
        out.meta.homepage = Some(v);
    }
    if let Some(v) = str_of(&root, "icon") {
        out.meta.icon = Some(v);
    }
    out.meta.arguments_desc = str_of(&root, "compat_arguments_desc");
    for (k, v) in top {
        if let (Some(ks), Some(vs)) = (scalar_str(k), scalar_str(v)) {
            out.meta.raw.insert(ks.to_ascii_lowercase(), vs);
        }
    }

    // 参数声明：compat_arguments / env_schema / compat_arguments_schema（同键合并 schema 元数据）
    let mut arg_indices: BTreeMap<String, usize> = BTreeMap::new();
    if let Some(Yaml::Hash(args_map)) = get(&root, "compat_arguments") {
        for (idx, (k, v)) in args_map.iter().enumerate() {
            let Some(arg_name) = scalar_str(k) else {
                continue;
            };
            if arg_indices.contains_key(&arg_name) {
                continue;
            }
            let is_bool = matches!(v, Yaml::Boolean(_));
            let default = scalar_str(v);
            arg_indices.insert(arg_name.clone(), out.arguments.len());
            out.arguments.push(ArgumentDef {
                name: arg_name.clone(),
                kind: if is_bool { "switch" } else { "input" }.into(),
                default: default.clone(),
                options: Vec::new(),
                typed: None,
                tag: None,
                desc: None,
                raw: format!("{arg_name}:{}", default.as_deref().unwrap_or("")),
                source: src(idx + 1),
            });
        }
    }
    for schema_key in ["env_schema", "compat_arguments_schema"] {
        if let Some(Yaml::Hash(schema)) = get(&root, schema_key) {
            for (idx, (k, v)) in schema.iter().enumerate() {
                let Some(arg_name) = scalar_str(k) else {
                    continue;
                };
                let default = str_of(v, "default_value")
                    .or_else(|| str_of(v, "default"))
                    .or_else(|| scalar_str(v));
                let options: Vec<String> = match get(v, "options") {
                    Some(Yaml::Array(arr)) => arr.iter().filter_map(scalar_str).collect(),
                    _ => Vec::new(),
                };
                let is_bool = matches!(
                    get(v, "default_value").or_else(|| get(v, "default")),
                    Some(Yaml::Boolean(_))
                ) || str_of(v, "type").is_some_and(|t| {
                    t.eq_ignore_ascii_case("boolean") || t.eq_ignore_ascii_case("bool")
                });
                let kind = if !options.is_empty() {
                    "select"
                } else if is_bool {
                    "switch"
                } else {
                    "input"
                };
                let tag = str_of(v, "name").or_else(|| str_of(v, "title"));
                let desc = str_of(v, "description").or_else(|| str_of(v, "desc"));
                if let Some(&pos) = arg_indices.get(&arg_name) {
                    let existing = &mut out.arguments[pos];
                    if !options.is_empty() {
                        existing.options = options;
                        existing.kind = "select".into();
                    } else if is_bool && existing.kind == "input" {
                        existing.kind = "switch".into();
                    }
                    if existing.default.is_none() {
                        existing.default = default.or_else(|| existing.options.first().cloned());
                    }
                    if existing.tag.is_none() {
                        existing.tag = tag;
                    }
                    if existing.desc.is_none() {
                        existing.desc = desc;
                    }
                    continue;
                }
                arg_indices.insert(arg_name.clone(), out.arguments.len());
                out.arguments.push(ArgumentDef {
                    name: arg_name.clone(),
                    kind: kind.into(),
                    default: default.clone().or_else(|| options.first().cloned()),
                    options,
                    typed: None,
                    tag,
                    desc,
                    raw: format!("{arg_name}:{}", default.as_deref().unwrap_or("")),
                    source: src(idx + 1),
                });
            }
        }
    }

    // mitm
    if let Some(mitm) = get(&root, "mitm") {
        let mut hosts = Vec::new();
        if let Some(hostnames) = get(mitm, "hostnames") {
            match hostnames {
                Yaml::Array(items) => {
                    for h in items {
                        if let Some(s) = scalar_str(h) {
                            let s = s.trim();
                            if !s.is_empty() {
                                hosts.push(s.to_owned());
                            }
                        }
                    }
                }
                Yaml::Hash(_) => {
                    if let Some(Yaml::Array(inc)) = get(hostnames, "includes") {
                        for h in inc {
                            if let Some(s) = scalar_str(h) {
                                let s = s.trim();
                                if !s.is_empty() {
                                    hosts.push(s.to_owned());
                                }
                            }
                        }
                    }
                    if let Some(Yaml::Array(exc)) = get(hostnames, "excludes") {
                        for h in exc {
                            if let Some(s) = scalar_str(h) {
                                let s = s.trim();
                                if !s.is_empty() {
                                    hosts.push(if s.starts_with('-') {
                                        s.to_owned()
                                    } else {
                                        format!("-{s}")
                                    });
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if !hosts.is_empty() {
            out.mitm.push(format!("hostname = %APPEND% {}", hosts.join(", ")));
        }
    }

    // hosts
    if let Some(Yaml::Hash(hosts_map)) = get(&root, "hosts") {
        parse_egern_hosts_map(hosts_map, &mut out.hosts);
    }

    // dns（提取 hosts 与可解析的 forward 规则）
    if let Some(dns) = get(&root, "dns") {
        parse_egern_dns(dns, &mut out.hosts);
    }

    // http_engine_hosts / real_ip_domains（对应 General 的 force-http-engine-hosts 与 always-real-ip）
    for (field, general_key) in [
        ("http_engine_hosts", "force-http-engine-hosts"),
        ("real_ip_domains", "always-real-ip"),
    ] {
        if let Some(val) = get(&root, field) {
            let items: Vec<String> = match val {
                Yaml::Array(arr) => arr
                    .iter()
                    .filter_map(scalar_str)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect(),
                _ => scalar_str(val)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .into_iter()
                    .collect(),
            };
            if !items.is_empty() {
                out.general
                    .push(format!("{general_key} = %APPEND% {}", items.join(", ")));
            }
        }
    }

    // rules
    if let Some(Yaml::Array(rules)) = get(&root, "rules") {
        for item in rules {
            match item {
                Yaml::String(line) => {
                    let line = line.trim();
                    if !line.is_empty() {
                        out.rules.push(line.to_owned());
                    }
                }
                Yaml::Hash(map) => {
                    if is_disabled(item) {
                        continue;
                    }
                    if let Some(line) = egern_rule_entry(item, map) {
                        out.rules.push(line);
                    } else {
                        let keys: Vec<String> = map.keys().filter_map(scalar_str).collect();
                        out.warnings.push(format!(
                            "{name}: unsupported Egern rule `{}` ignored",
                            keys.join(",")
                        ));
                    }
                }
                _ => {}
            }
        }
    }

    // rewrites（Egern v2 统一改写列表）
    if let Some(Yaml::Array(items)) = get(&root, "rewrites") {
        for (idx, item) in items.iter().enumerate() {
            if is_disabled(item) {
                continue;
            }
            parse_egern_v2_rewrite(item, idx + 1, name, &mut out);
        }
    }

    // body_rewrites
    if let Some(Yaml::Array(items)) = get(&root, "body_rewrites") {
        for (idx, item) in items.iter().enumerate() {
            if is_disabled(item) {
                continue;
            }
            let Yaml::Hash(map) = item else { continue };
            // 扁平写法：`- match: ..., find: ..., replace: ..., type: response` 或 `filter:`/`jq:`
            if get(item, "match").is_some() {
                parse_egern_flat_body_rewrite(item, idx + 1, name, &mut out);
                continue;
            }
            for (k, v) in map {
                let Some(kind) = scalar_str(k) else { continue };
                if is_disabled(v) {
                    continue;
                }
                let Some(pattern) = str_of(v, "match") else {
                    out.warnings.push(format!("{name}: body_rewrites[{idx}] missing match"));
                    continue;
                };
                match kind.as_str() {
                    "response_regex" | "request_regex" => {
                        if !push_egern_body_rewrite(
                            kind.starts_with("response"),
                            &pattern,
                            v,
                            false,
                            src(idx + 1),
                            &mut out.rewrites,
                        ) {
                            out.warnings.push(format!("{name}: body_rewrites[{idx}] missing find"));
                        }
                    }
                    "response_jq" | "request_jq" => {
                        if !push_egern_body_rewrite(
                            kind.starts_with("response"),
                            &pattern,
                            v,
                            true,
                            src(idx + 1),
                            &mut out.rewrites,
                        ) {
                            out.warnings.push(format!("{name}: body_rewrites[{idx}] missing filter"));
                        }
                    }
                    other => {
                        out.warnings.push(format!(
                            "{name}: unsupported Egern body_rewrites kind `{other}` ignored"
                        ));
                    }
                }
            }
        }
    }

    // url_rewrites
    if let Some(Yaml::Array(items)) = get(&root, "url_rewrites") {
        for (idx, item) in items.iter().enumerate() {
            if is_disabled(item) {
                continue;
            }
            let Some((pattern, location, action)) = egern_url_rewrite(item) else {
                out.warnings.push(format!("{name}: url_rewrites[{idx}] unsupported format ignored"));
                continue;
            };
            let pat = safe_body_regex(&pattern);
            let text = if location == "-" {
                format!("{pat} - {action}")
            } else {
                format!("{pat} {} {action}", double_quote(&location))
            };
            out.rewrites.push(RewriteRule {
                section: "url rewrite".into(),
                text,
                source: src(idx + 1),
            });
        }
    }

    // header_rewrites
    if let Some(Yaml::Array(items)) = get(&root, "header_rewrites") {
        for (idx, item) in items.iter().enumerate() {
            if is_disabled(item) {
                continue;
            }
            let Yaml::Hash(map) = item else { continue };
            if get(item, "match").is_some() && get(item, "name").is_some() {
                if let Some(kind) = str_of(item, "type").or_else(|| str_of(item, "action")) {
                    push_egern_header_rewrite(&kind, item, idx + 1, name, &mut out.rewrites);
                }
                continue;
            }
            for (k, v) in map {
                let Some(kind) = scalar_str(k) else { continue };
                if is_disabled(v) {
                    continue;
                }
                push_egern_header_rewrite(&kind, v, idx + 1, name, &mut out.rewrites);
            }
        }
    }

    // map_locals
    if let Some(Yaml::Array(items)) = get(&root, "map_locals") {
        for (idx, item) in items.iter().enumerate() {
            if is_disabled(item) {
                continue;
            }
            let Some(pattern) = str_of(item, "match") else {
                continue;
            };
            if let Some(rule) = build_egern_map_local(&pattern, item, src(idx + 1)) {
                out.rewrites.push(rule);
            }
        }
    }

    // scriptings
    if let Some(Yaml::Array(items)) = get(&root, "scriptings") {
        for (idx, item) in items.iter().enumerate() {
            if is_disabled(item) {
                continue;
            }
            let Yaml::Hash(map) = item else { continue };
            // 扁平写法：`- name: ..., type: request|response|schedule|generic|network, script_url: ...`
            if get(item, "script_url").is_some() || get(item, "script_path").is_some() {
                let kind = str_of(item, "type").unwrap_or_else(|| "generic".into());
                match egern_script(&kind, item, idx + 1, name) {
                    Some(decl) => out.scripts.push(decl),
                    None => out.warnings.push(format!(
                        "{name}: unsupported or incomplete Egern script kind `{kind}` ignored"
                    )),
                }
                continue;
            }
            for (k, v) in map {
                let Some(kind) = scalar_str(k) else { continue };
                if is_disabled(v) {
                    continue;
                }
                let Some(decl) = egern_script(&kind, v, idx + 1, name) else {
                    if get(v, "script_text").is_some()
                        && get(v, "script_url").is_none()
                        && get(v, "script_path").is_none()
                        && get(v, "url").is_none()
                    {
                        out.warnings.push(format!(
                            "{name}: inline Egern script_text for `{kind}` is not supported yet"
                        ));
                    } else {
                        out.warnings.push(format!(
                            "{name}: unsupported or incomplete Egern script kind `{kind}` ignored"
                        ));
                    }
                    continue;
                };
                out.scripts.push(decl);
            }
        }
    }

    // 保留无法识别的顶层节告警（忽略已知元数据、已解析字段）。
    for (k, v) in top {
        let Some(key) = scalar_str(k) else { continue };
        let key_low = key.to_ascii_lowercase();
        if SUPPORTED_TOP_LEVEL_KEYS.contains(&key_low.as_str()) {
            continue;
        }
        if key_low == "rule_sets" && matches!(v, Yaml::Array(a) if a.is_empty()) {
            continue;
        }
        out.warnings
            .push(format!("{name}: unsupported Egern field `{key}` ignored"));
    }

    Ok(out)
}

fn parse_egern_hosts_map(hosts_map: &yaml_rust2::yaml::Hash, out: &mut Vec<String>) {
    for (k, v) in hosts_map {
        let Some(domain) = scalar_str(k) else { continue };
        match v {
            Yaml::Array(arr) => {
                let vals: Vec<String> = arr.iter().filter_map(scalar_str).collect();
                if !vals.is_empty() {
                    out.push(format!("{domain} = {}", vals.join(", ")));
                }
            }
            _ => {
                if let Some(val) = scalar_str(v) {
                    out.push(format!("{domain} = {val}"));
                }
            }
        }
    }
}

fn parse_egern_dns(dns: &Yaml, out_hosts: &mut Vec<String>) {
    if let Some(Yaml::Hash(hosts_map)) = get(dns, "hosts") {
        parse_egern_hosts_map(hosts_map, out_hosts);
    }
    let mut upstreams: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(Yaml::Hash(up)) = get(dns, "upstreams") {
        for (k, v) in up {
            let Some(name) = scalar_str(k) else { continue };
            let list: Vec<String> = match v {
                Yaml::Array(arr) => arr.iter().filter_map(scalar_str).collect(),
                _ => scalar_str(v).into_iter().collect(),
            };
            if !list.is_empty() {
                upstreams.insert(name, list);
            }
        }
    }
    if let Some(Yaml::Array(forward)) = get(dns, "forward") {
        for item in forward {
            if is_disabled(item) {
                continue;
            }
            let Yaml::Hash(map) = item else { continue };
            for (k, v) in map {
                let Some(kind) = scalar_str(k) else { continue };
                if is_disabled(v) {
                    continue;
                }
                let Some(matched) = str_of(v, "match") else { continue };
                let Some(val) = str_of(v, "value") else { continue };
                let pattern = match kind.as_str() {
                    "domain" => matched,
                    "domain_suffix" => format!("*.{}", matched.trim_start_matches('.')),
                    "domain_wildcard" => matched,
                    _ => continue,
                };
                let servers = upstreams
                    .get(&val)
                    .map(|xs| xs.join(", "))
                    .unwrap_or(val);
                if !servers.is_empty() {
                    out_hosts.push(format!("{pattern} = server:{servers}"));
                }
            }
        }
    }
}

fn build_egern_map_local(pattern: &str, item: &Yaml, source: ModuleSource) -> Option<RewriteRule> {
    let mut parts = vec![safe_body_regex(pattern)];
    if let Some(status) = str_of(item, "status_code").or_else(|| str_of(item, "status")) {
        parts.push(format!("status-code={status}"));
    }
    if let Some(b64) = str_of(item, "body_base64") {
        parts.push("data-type=base64".into());
        parts.push(format!("data={}", double_quote(&b64)));
    } else if let Some(body) = str_of(item, "body") {
        if bool_of(item, "base64") == Some(true) || bool_of(item, "binary") == Some(true) {
            parts.push("data-type=base64".into());
        } else {
            parts.push("data-type=text".into());
        }
        parts.push(format!("data={}", double_quote(&body)));
    } else if let Some(file) = str_of(item, "to")
        .or_else(|| str_of(item, "file"))
        .or_else(|| str_of(item, "source_file"))
    {
        parts.push("data-type=file".into());
        parts.push(format!("data={}", double_quote(&file)));
    } else {
        parts.push("data-type=text".into());
        parts.push("data=\"\"".into());
    }
    if let Some(Yaml::Hash(hdrs)) = get(item, "headers") {
        let pairs: Vec<String> = hdrs
            .iter()
            .filter_map(|(k, v)| {
                let k = scalar_str(k)?.trim().to_owned();
                let v = scalar_str(v).unwrap_or_default();
                let v = v.trim();
                if k.is_empty() {
                    return None;
                }
                // 部分转换器把裸 MIME 类型写成 `application/json: ''`，规范化为 Content-Type 头。
                if v.is_empty() && k.contains('/') {
                    Some(format!("Content-Type: {k}"))
                } else {
                    Some(format!("{k}: {v}"))
                }
            })
            .collect();
        if !pairs.is_empty() {
            let encoded = if pairs.iter().any(|p| p.contains('|')) {
                let mut block = pairs.join("\r\n");
                block.push_str("\r\n");
                base64_encode(block.as_bytes())
            } else {
                pairs.join("|")
            };
            parts.push(format!("header={}", double_quote(&encoded)));
        }
    }
    Some(RewriteRule {
        section: "map local".into(),
        text: parts.join(" "),
        source,
    })
}

fn push_egern_body_rewrite(
    is_response: bool,
    pattern: &str,
    v: &Yaml,
    jq_only: bool,
    source: ModuleSource,
    out: &mut Vec<RewriteRule>,
) -> bool {
    let pat = safe_body_regex(pattern);
    if let Some(filter) = str_of(v, "filter").or_else(|| str_of(v, "jq")) {
        let stage = if is_response {
            "http-response-jq"
        } else {
            "http-request-jq"
        };
        out.push(RewriteRule {
            section: "body rewrite".into(),
            text: format!("{stage} {pat} {}", double_quote(&filter)),
            source,
        });
        return true;
    }
    if jq_only {
        return false;
    }
    if let Some(find) = str_of(v, "find").or_else(|| str_of(v, "regex")) {
        let replace = str_of(v, "replace")
            .or_else(|| str_of(v, "replacement"))
            .unwrap_or_default();
        let stage = if is_response {
            "http-response"
        } else {
            "http-request"
        };
        out.push(RewriteRule {
            section: "body rewrite".into(),
            text: format!(
                "{stage} {pat} {} {}",
                safe_body_regex(&find),
                double_quote(&replace)
            ),
            source,
        });
        return true;
    }
    false
}

fn parse_egern_v2_rewrite(item: &Yaml, line: usize, module_name: &str, out: &mut ModuleIR) {
    let Some(pattern) = str_of(item, "match") else {
        out.warnings
            .push(format!("{module_name}: rewrites[{line}] missing match"));
        return;
    };
    let Some(Yaml::Array(actions)) = get(item, "actions") else {
        out.warnings
            .push(format!("{module_name}: rewrites[{line}] missing actions"));
        return;
    };
    let src = ModuleSource {
        name: module_name.into(),
        line,
    };
    for act in actions {
        let Yaml::Hash(map) = act else { continue };
        for (k, v) in map {
            let Some(kind) = scalar_str(k) else { continue };
            match kind.as_str() {
                "respond" => {
                    if let Some(rule) = build_egern_map_local(&pattern, v, src.clone()) {
                        out.rewrites.push(rule);
                    }
                }
                "redirect" => {
                    let pat = safe_body_regex(&pattern);
                    let loc = str_of(v, "location").unwrap_or_else(|| "-".into());
                    if let Some(reject_op) = egern_reject_location(&loc) {
                        out.rewrites.push(RewriteRule {
                            section: "url rewrite".into(),
                            text: format!("{pat} - {reject_op}"),
                            source: src.clone(),
                        });
                    } else {
                        let status = str_of(v, "status")
                            .or_else(|| str_of(v, "status_code"))
                            .unwrap_or_else(|| "302".into());
                        out.rewrites.push(RewriteRule {
                            section: "url rewrite".into(),
                            text: format!("{pat} {} {status}", double_quote(&loc)),
                            source: src.clone(),
                        });
                    }
                }
                "url_rewrite" | "url" => {
                    if let Some(loc) = str_of(v, "location") {
                        out.rewrites.push(RewriteRule {
                            section: "url rewrite".into(),
                            text: format!("{} {} header", safe_body_regex(&pattern), double_quote(&loc)),
                            source: src.clone(),
                        });
                    }
                }
                k if k == "reject" || k.starts_with("reject_") || k.starts_with("reject-") => {
                    let op = k.to_ascii_lowercase().replace('_', "-");
                    out.rewrites.push(RewriteRule {
                        section: "url rewrite".into(),
                        text: format!("{} - {op}", safe_body_regex(&pattern)),
                        source: src.clone(),
                    });
                }
                "response_body" | "request_body" => {
                    push_egern_body_rewrite(
                        kind.starts_with("response"),
                        &pattern,
                        v,
                        false,
                        src.clone(),
                        &mut out.rewrites,
                    );
                }
                "response_header" | "request_header" => {
                    let stage = if kind.starts_with("response") {
                        "http-response"
                    } else {
                        "http-request"
                    };
                    if let Some(hdr_name) = str_of(v, "name") {
                        let op = str_of(v, "action")
                            .or_else(|| str_of(v, "op"))
                            .unwrap_or_else(|| {
                                if get(v, "value").is_some() {
                                    "replace".into()
                                } else {
                                    "delete".into()
                                }
                            });
                        let op_key = format!(
                            "{}_{}",
                            if stage == "http-response" { "response" } else { "request" },
                            op.to_ascii_lowercase()
                        );
                        let mut synthetic = yaml_rust2::yaml::Hash::new();
                        synthetic.insert(Yaml::String("match".into()), Yaml::String(pattern.clone()));
                        synthetic.insert(Yaml::String("name".into()), Yaml::String(hdr_name));
                        if let Some(val) = get(v, "value") {
                            synthetic.insert(Yaml::String("value".into()), val.clone());
                        }
                        if let Some(find) = get(v, "find").or_else(|| get(v, "regex")) {
                            synthetic.insert(Yaml::String("find".into()), find.clone());
                        }
                        if let Some(rep) = get(v, "replace").or_else(|| get(v, "replacement")) {
                            synthetic.insert(Yaml::String("replace".into()), rep.clone());
                        }
                        push_egern_header_rewrite(
                            &op_key,
                            &Yaml::Hash(synthetic),
                            line,
                            module_name,
                            &mut out.rewrites,
                        );
                    }
                }
                "response_script" | "request_script" => {
                    let script_kind = if kind == "response_script" {
                        "http_response"
                    } else {
                        "http_request"
                    };
                    let mut synthetic = match v {
                        Yaml::Hash(h) => h.clone(),
                        _ => continue,
                    };
                    synthetic
                        .entry(Yaml::String("match".into()))
                        .or_insert_with(|| Yaml::String(pattern.clone()));
                    if let Some(decl) =
                        egern_script(script_kind, &Yaml::Hash(synthetic), line, module_name)
                    {
                        out.scripts.push(decl);
                    } else {
                        out.warnings.push(format!(
                            "{module_name}: incomplete Egern rewrites action `{kind}` ignored"
                        ));
                    }
                }
                other => {
                    out.warnings.push(format!(
                        "{module_name}: unsupported Egern rewrites action `{other}` ignored"
                    ));
                }
            }
        }
    }
}

fn parse_egern_flat_body_rewrite(item: &Yaml, line: usize, module_name: &str, out: &mut ModuleIR) {
    let Some(pattern) = str_of(item, "match") else {
        return;
    };
    let stage_raw = str_of(item, "type")
        .or_else(|| str_of(item, "stage"))
        .unwrap_or_else(|| "response".into())
        .to_ascii_lowercase();
    let is_response = !stage_raw.contains("request");
    let src = ModuleSource {
        name: module_name.into(),
        line,
    };
    if !push_egern_body_rewrite(is_response, &pattern, item, false, src, &mut out.rewrites) {
        out.warnings.push(format!(
            "{module_name}: body_rewrites[{line}] missing find or filter"
        ));
    }
}

fn push_egern_header_rewrite(
    kind: &str,
    v: &Yaml,
    line: usize,
    module_name: &str,
    out: &mut Vec<RewriteRule>,
) {
    let Some(pattern) = str_of(v, "match") else {
        return;
    };
    let pat = safe_body_regex(&pattern);
    let Some(hdr_name) = str_of(v, "name") else {
        return;
    };
    let (stage, op, mode) = match kind.to_ascii_lowercase().as_str() {
        "request_add" => ("http-request", "header-add", 1),
        "request_replace" | "request_set" => ("http-request", "header-replace", 1),
        "request_delete" | "request_del" => ("http-request", "header-del", 0),
        "request_replace_regex" => ("http-request", "header-replace-regex", 2),
        "response_add" => ("http-response", "header-add", 1),
        "response_replace" | "response_set" => ("http-response", "header-replace", 1),
        "response_delete" | "response_del" => ("http-response", "header-del", 0),
        "response_replace_regex" => ("http-response", "header-replace-regex", 2),
        _ => return,
    };
    let text = match mode {
        0 => format!("{stage} {pat} {op} {hdr_name}"),
        1 => {
            let val = str_of(v, "value").unwrap_or_default();
            format!("{stage} {pat} {op} {hdr_name} {}", double_quote(&val))
        }
        2 => {
            let Some(find) = str_of(v, "find").or_else(|| str_of(v, "regex")) else {
                return;
            };
            let rep = str_of(v, "replace")
                .or_else(|| str_of(v, "replacement"))
                .unwrap_or_default();
            format!(
                "{stage} {pat} {op} {hdr_name} {} {}",
                safe_body_regex(&find),
                double_quote(&rep)
            )
        }
        _ => return,
    };
    out.push(RewriteRule {
        section: "header rewrite".into(),
        text,
        source: ModuleSource {
            name: module_name.into(),
            line,
        },
    });
}

/// 识别 Egern 虚拟拒绝目标（`http://reject/`、`http://reject-dict/` 及裸写法 `reject`、`reject-200` 等）。
fn egern_reject_location(loc: &str) -> Option<&'static str> {
    let trimmed = loc.trim().trim_end_matches('/');
    let host = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    match host.as_str() {
        "reject" => Some("reject"),
        "reject-200" | "reject_200" => Some("reject-200"),
        "reject-dict" | "reject_dict" => Some("reject-dict"),
        "reject-array" | "reject_array" => Some("reject-array"),
        "reject-img" | "reject_img" | "reject-tinygif" | "reject_tinygif" => Some("reject-img"),
        "reject-video" | "reject_video" => Some("reject-video"),
        "reject-drop" | "reject_drop" => Some("reject-drop"),
        "reject-no-drop" | "reject_no_drop" => Some("reject-no-drop"),
        _ => None,
    }
}

fn egern_reject_with_status(reject_op: &'static str, v: &Yaml) -> &'static str {
    if reject_op == "reject"
        && str_of(v, "status_code")
            .or_else(|| str_of(v, "status"))
            .as_deref()
            == Some("200")
    {
        "reject-200"
    } else {
        reject_op
    }
}

fn map_egern_rule_kind(kind: &str) -> Option<&'static str> {
    match kind.to_ascii_lowercase().as_str() {
        "domain" => Some("DOMAIN"),
        "domain_suffix" => Some("DOMAIN-SUFFIX"),
        "domain_keyword" => Some("DOMAIN-KEYWORD"),
        "domain_wildcard" => Some("DOMAIN-WILDCARD"),
        "domain_regex" => Some("DOMAIN-REGEX"),
        "url_regex" => Some("URL-REGEX"),
        "ip_cidr" => Some("IP-CIDR"),
        "ip_cidr6" => Some("IP-CIDR6"),
        "geoip" => Some("GEOIP"),
        "asn" | "ip_asn" => Some("IP-ASN"),
        "dest_port" | "dst_port" => Some("DST-PORT"),
        "src_port" => Some("SRC-PORT"),
        "src_ip_cidr" => Some("SRC-IP-CIDR"),
        "protocol" => Some("PROTOCOL"),
        "network" => Some("NETWORK"),
        "user_agent" => Some("USER-AGENT"),
        "rule_set" => Some("RULE-SET"),
        "domain_set" => Some("DOMAIN-SET"),
        "process_name" => Some("PROCESS-NAME"),
        _ => None,
    }
}

/// 将 Egern 规则对象（嵌套、扁平简写、显式 `type:`、或逻辑 `and`/`or`/`not`）转为统一规则行。
fn egern_rule_entry(item: &Yaml, map: &yaml_rust2::yaml::Hash) -> Option<String> {
    egern_rule_item(item, map, true, 0)
}

fn egern_rule_item(
    item: &Yaml,
    map: &yaml_rust2::yaml::Hash,
    need_policy: bool,
    depth: usize,
) -> Option<String> {
    if depth > MAX_RULE_DEPTH {
        return None;
    }
    // 形式 3：显式 `{ type: domain, match: a.com, policy: REJECT }`
    if let Some(ty_raw) = str_of(item, "type") {
        return egern_rule_node(&ty_raw, item, need_policy, depth);
    }
    // 形式 1：单键嵌套 `{ domain: { match: a.com, policy: REJECT } }` 或 `{ and: { match: [...], policy: REJECT } }`
    if map.len() == 1 {
        let (k, v) = map.iter().next()?;
        let kind = scalar_str(k)?;
        if matches!(v, Yaml::Hash(_)) {
            return egern_rule_node(&kind, v, need_policy, depth);
        }
    }
    // 形式 2：扁平简写 `{ domain: sair.box, policy: DIRECT, no_resolve: true }` 或复合子规则 `{ ip_cidr: 1.2.3.0/24, no_resolve: true }`
    let policy = if need_policy {
        Some(str_of(item, "policy")?)
    } else {
        None
    };
    let no_resolve = if bool_of(item, "no_resolve") == Some(true) {
        ",no-resolve"
    } else {
        ""
    };
    for (k, v) in map {
        let Some(kind) = scalar_str(k) else { continue };
        if matches!(
            kind.to_ascii_lowercase().as_str(),
            "policy" | "no_resolve" | "disabled" | "enabled" | "enable" | "name"
        ) {
            continue;
        }
        if let Some(ty) = map_egern_rule_kind(&kind) {
            let matched = scalar_str(v)?;
            return Some(match policy {
                Some(p) => format!("{ty},{matched},{p}{no_resolve}"),
                None => format!("{ty},{matched}{no_resolve}"),
            });
        }
    }
    None
}

fn egern_rule_node(kind: &str, v: &Yaml, need_policy: bool, depth: usize) -> Option<String> {
    if depth > MAX_RULE_DEPTH {
        return None;
    }
    let kind_low = kind.to_ascii_lowercase();
    if kind_low == "default" {
        let policy = str_of(v, "policy")?;
        return Some(format!("FINAL,{policy}"));
    }
    if matches!(kind_low.as_str(), "and" | "or" | "not") {
        let op = kind_low.to_ascii_uppercase();
        let policy = if need_policy {
            Some(str_of(v, "policy")?)
        } else {
            None
        };
        let sub_nodes: Vec<&Yaml> = match get(v, "match") {
            Some(Yaml::Array(arr)) => arr.iter().collect(),
            Some(single @ Yaml::Hash(_)) => vec![single],
            _ => return None,
        };
        let mut rendered = Vec::with_capacity(sub_nodes.len());
        for sub in sub_nodes {
            if is_disabled(sub) {
                continue;
            }
            let Yaml::Hash(sub_map) = sub else {
                return None;
            };
            let part = egern_rule_item(sub, sub_map, false, depth + 1)?;
            rendered.push(format!("({part})"));
        }
        if rendered.is_empty() {
            return None;
        }
        let body = format!("{op},({})", rendered.join(","));
        return Some(match policy {
            Some(p) => format!("{body},{p}"),
            None => body,
        });
    }
    let ty = map_egern_rule_kind(&kind_low)?;
    let matched = str_of(v, "match")?;
    let no_resolve = if bool_of(v, "no_resolve") == Some(true) {
        ",no-resolve"
    } else {
        ""
    };
    if need_policy {
        let policy = str_of(v, "policy")?;
        Some(format!("{ty},{matched},{policy}{no_resolve}"))
    } else {
        Some(format!("{ty},{matched}{no_resolve}"))
    }
}

fn egern_url_rewrite(item: &Yaml) -> Option<(String, String, String)> {
    let target = if let Yaml::Hash(map) = item {
        if map.len() == 1 {
            let (k, v) = map.iter().next()?;
            if matches!(v, Yaml::Hash(_)) {
                if is_disabled(v) {
                    return None;
                }
                let kind = scalar_str(k)?;
                let pattern = str_of(v, "match")?;
                let location = str_of(v, "location").unwrap_or_else(|| "-".into());
                if let Some(reject_op) = egern_reject_location(&location) {
                    let op = egern_reject_with_status(reject_op, v);
                    return Some((pattern, "-".into(), op.into()));
                }
                let action = match kind.as_str() {
                    "redirect" => str_of(v, "status_code")
                        .or_else(|| str_of(v, "status"))
                        .unwrap_or_else(|| "302".into()),
                    "header" | "url_rewrite" => str_of(v, "type")
                        .or_else(|| str_of(v, "status_code"))
                        .or_else(|| str_of(v, "status"))
                        .unwrap_or_else(|| "header".into()),
                    "reject" => "reject".into(),
                    other if other.starts_with("reject") => other.replace('_', "-"),
                    _ => return None,
                };
                return Some((pattern, location, action));
            }
        }
        item
    } else {
        return None;
    };
    let pattern = str_of(target, "match")?;
    let location = str_of(target, "location").unwrap_or_else(|| "-".into());
    if let Some(reject_op) = egern_reject_location(&location) {
        let op = egern_reject_with_status(reject_op, target);
        return Some((pattern, "-".into(), op.into()));
    }
    let action = str_of(target, "type")
        .or_else(|| str_of(target, "action"))
        .or_else(|| str_of(target, "status_code"))
        .or_else(|| str_of(target, "status"))
        .unwrap_or_else(|| {
            if location == "-" {
                "reject".into()
            } else {
                "302".into()
            }
        })
        .to_ascii_lowercase()
        .replace('_', "-");
    Some((pattern, location, action))
}

fn egern_script(kind: &str, v: &Yaml, line: usize, module_name: &str) -> Option<ScriptDecl> {
    let kind_low = kind.to_ascii_lowercase();
    let script_type = match kind_low.as_str() {
        "http_request" | "http-request" | "request" => "http-request",
        "http_response" | "http-response" | "response" => "http-response",
        "schedule" | "cron" => "cron",
        "generic" => "generic",
        "network_changed" | "network-changed" | "network" => "event",
        _ => return None,
    };
    let script_url = str_of(v, "script_url")
        .or_else(|| str_of(v, "script_path"))
        .or_else(|| str_of(v, "url"))?;
    let script_name = str_of(v, "name").unwrap_or_else(|| format!("script-{line}"));
    let mut opts = vec![
        format!("type={script_type}"),
        format!("script-path={}", double_quote(&script_url)),
        format!("tag={}", double_quote(&script_name)),
    ];
    if let Some(pattern) = str_of(v, "match") {
        opts.push(format!("pattern={}", double_quote(&pattern)));
    }
    if script_type == "cron" {
        let cron = str_of(v, "cron")
            .or_else(|| str_of(v, "cron_expr"))
            .or_else(|| str_of(v, "cronexp"))?;
        opts.push(format!("cronexp={}", double_quote(&cron)));
    }
    if script_type == "event" {
        opts.push("event-name=network-changed".into());
    }
    if bool_of(v, "body_required") == Some(true) || bool_of(v, "require_body") == Some(true) {
        opts.push("requires-body=true".into());
    }
    if bool_of(v, "binary_body") == Some(true) || bool_of(v, "binary") == Some(true) {
        opts.push("binary-body-mode=true".into());
    }
    if let Some(max_size) = str_of(v, "max_size") {
        opts.push(format!("max-size={max_size}"));
    }
    if let Some(timeout) = str_of(v, "timeout") {
        opts.push(format!("timeout={timeout}"));
    }
    if let Some(interval) = str_of(v, "update_interval") {
        opts.push(format!("script-update-interval={interval}"));
    }
    if is_disabled(v) {
        opts.push("enable=false".into());
    }
    if let Some(arg) = extract_compat_argument(v) {
        opts.push(format!("argument={}", double_quote(&arg)));
    }
    let env = extract_script_env(v);
    Some(ScriptDecl {
        text: format!("script_{line} = {}", opts.join(", ")),
        source: ModuleSource {
            name: module_name.into(),
            line,
        },
        env,
    })
}

fn extract_script_env(v: &Yaml) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for container in ["arguments", "env"] {
        if let Some(Yaml::Hash(map)) = get(v, container) {
            for (k, val) in map {
                let Some(key) = scalar_str(k) else {
                    continue;
                };
                if key == "_compat.$argument" {
                    continue;
                }
                if let Some(s) = scalar_str(val) {
                    out.insert(key, s);
                }
            }
        }
    }
    out
}

fn extract_compat_argument(v: &Yaml) -> Option<String> {
    for container in ["arguments", "env"] {
        if let Some(node) = get(v, container) {
            if let Some(s) = scalar_str(node) {
                return Some(s);
            }
            if let Some(compat) = str_of(node, "_compat.$argument") {
                return Some(compat);
            }
        }
    }
    str_of(v, "argument")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_egern_yaml_body_rewrites_scripts_rules_and_mitm() {
        let yaml = r#"
name: Demo Egern Module
description: Demo description
compat_arguments:
  region: CN
  switch_on: true
compat_arguments_desc: |
  region: Country code
mitm:
  hostnames:
    includes:
      - api.example.com
    excludes:
      - skip.example.com
rules:
  - domain: a.example.com
    policy: DIRECT
  - domain_suffix:
      match: b.example.com
      policy: REJECT
  - domain_wildcard:
      match: "mquic-*.example.com"
      policy: REJECT
  - and:
      match:
        - or:
            match:
              - asn:
                  match: '714'
                  no_resolve: true
              - asn:
                  match: '6185'
                  no_resolve: true
        - protocol:
            match: UDP
      policy: REJECT
url_rewrites:
  - match: ^https://ad\.example\.com/
    location: http://reject-dict/
    status_code: 307
body_rewrites:
  - response_jq:
      match: ^https://api\.example\.com/feed
      filter: 'del(.ads)'
scriptings:
  - http_response:
      name: Demo Script
      match: ^https://api\.example\.com/data
      script_url: https://example.com/demo.js
      body_required: true
      arguments:
        _compat.$argument: region={{{region}}}
"#;
        assert!(is_egern_yaml(yaml));
        assert_eq!(crate::detect_format(yaml), ModuleFormat::Egern);
        let bound = crate::bind(yaml, ModuleFormat::Egern, &[("region".into(), "SG".into())]).unwrap();
        let ir = crate::parse_named(&bound.text, Some(ModuleFormat::Egern), "demo.yaml").unwrap();
        assert_eq!(ir.format, ModuleFormat::Egern);
        assert_eq!(ir.meta.name.as_deref(), Some("Demo Egern Module"));
        assert_eq!(ir.rules.len(), 4);
        assert_eq!(ir.rules[0], "DOMAIN,a.example.com,DIRECT");
        assert_eq!(ir.rules[1], "DOMAIN-SUFFIX,b.example.com,REJECT");
        assert_eq!(ir.rules[2], "DOMAIN-WILDCARD,mquic-*.example.com,REJECT");
        assert_eq!(
            ir.rules[3],
            "AND,((OR,((IP-ASN,714,no-resolve),(IP-ASN,6185,no-resolve))),(PROTOCOL,UDP)),REJECT"
        );
        assert!(ir.rewrites.iter().any(|r| r.section == "url rewrite" && r.text.ends_with(" - reject-dict")));
        assert!(ir.rewrites.iter().any(|r| r.section == "body rewrite" && r.text.contains("http-response-jq")));
        assert!(ir.scripts[0].text.contains("argument=\"region=SG\""));
        assert!(ir.warnings.is_empty(), "{:?}", ir.warnings);
    }

    #[test]
    fn parses_egern_v2_rewrites_env_schema_and_hashbang_header() {
        let yaml = r#"
#!name=Hashbang Egern
#!desc=Desc from comment
env_schema:
  ENABLE_HOOK:
    name: Enable hook
    default_value: true
rewrites:
  - match: ^https://api\.example\.com/splash
    actions:
      - respond:
          status: 200
          headers:
            Content-Type: application/json
          body: '{}'
  - match: ^https://api\.example\.com/feed
    actions:
      - response_body:
          jq: 'del(.banner)'
      - response_script:
          name: Hook
          url: https://example.com/hook.js
          body_required: true
          timeout: 10
map_locals:
  - match: ^https://api\.example\.com/empty
    headers:
      application/json: ''
    body: '{}'
scriptings:
  - name: FlatReq
    type: request
    match: ^https://api\.example\.com/req
    script_url: https://example.com/req.js
    require_body: true
    enable: "{{{ENABLE_HOOK}}}"
"#;
        assert!(is_egern_yaml(yaml));
        let bound = crate::bind(yaml, ModuleFormat::Egern, &[]).unwrap();
        let ir = crate::parse_named(&bound.text, Some(ModuleFormat::Egern), "v2.yaml").unwrap();
        assert_eq!(ir.meta.name.as_deref(), Some("Hashbang Egern"));
        assert_eq!(ir.rewrites.len(), 3);
        assert!(ir.rewrites[0].section == "map local" && ir.rewrites[0].text.contains("Content-Type: application/json"));
        assert!(ir.rewrites[1].section == "body rewrite" && ir.rewrites[1].text.contains("http-response-jq"));
        assert!(ir.rewrites[2].section == "map local" && ir.rewrites[2].text.contains("Content-Type: application/json"));
        assert_eq!(ir.scripts.len(), 2);
        assert!(ir.warnings.is_empty(), "{:?}", ir.warnings);
    }

    #[test]
    fn parses_egern_bare_reject_status_and_general_host_fields() {
        let yaml = r#"
name: Bare Reject & Hosts
http_engine_hosts:
  - m.client.example.com:80
real_ip_domains:
  - '*.real.example.com'
url_rewrites:
  - match: ^https://ad\.example\.com/splash
    location: reject
    status_code: 200
  - match: ^https://ad\.example\.com/banner
    location: reject-dict
scriptings:
  - schedule:
      name: InlineCron
      cron: "0 9 * * *"
      script_text: |
        $done();
"#;
        let ir = crate::parse_named(yaml, Some(ModuleFormat::Egern), "t.yaml").unwrap();
        assert_eq!(ir.format, ModuleFormat::Egern);
        assert!(ir.general.iter().any(|g| g == "force-http-engine-hosts = %APPEND% m.client.example.com:80"));
        assert!(ir.general.iter().any(|g| g == "always-real-ip = %APPEND% *.real.example.com"));
        assert!(ir.rewrites.iter().any(|r| r.text == r"^https://ad\.example\.com/splash - reject-200"));
        assert!(ir.rewrites.iter().any(|r| r.text == r"^https://ad\.example\.com/banner - reject-dict"));
        assert!(ir.warnings.iter().any(|w| w.contains("script_text")), "{:?}", ir.warnings);
    }

    #[test]
    fn preserves_egern_per_script_env_and_update_interval() {
        let yaml = r#"
name: Per Script Env
env_schema:
  REGION:
    name: Region
    default_value: CN
scriptings:
  - http_response:
      name: CleanFeed
      match: '^https://api\.example\.test/feed'
      script_url: https://example.test/clean.js
      body_required: true
      update_interval: 3600
      env:
        MODE: strip_ads
        FORCE: true
        _compat.$argument: "a=1"
"#;
        let ir = crate::parse_named(yaml, Some(ModuleFormat::Egern), "env.yaml").unwrap();
        assert_eq!(ir.scripts.len(), 1);
        assert_eq!(ir.scripts[0].env.get("MODE").map(String::as_str), Some("strip_ads"));
        assert_eq!(ir.scripts[0].env.get("FORCE").map(String::as_str), Some("true"));
        assert!(!ir.scripts[0].env.contains_key("_compat.$argument"));
        assert!(ir.scripts[0].text.contains("argument=\"a=1\""));
        assert!(ir.scripts[0].text.contains("script-update-interval=3600"));
    }

    #[test]
    fn parses_egern_map_locals_to_url_binary_body_and_quoted_args() {
        let yaml = r#"
name: MapLocal To & Binary
compat_arguments:
  Tabs: 1,2,3
map_locals:
  - match: ^https://app\.example\.test/settings/$
    to: https://assets.example.test/home.html
    status_code: 200
    headers:
      Content-Type: text/html
      Cache-Control: no-store
  - match: ^https://grpc\.example\.test/svc/Empty$
    status_code: 200
    headers:
      Content-Type: application/grpc
      grpc-status: '0'
    body: 'AAAAAAA='
    binary: true
scriptings:
  - http_response:
      name: Tabs
      match: ^https://app\.example\.test/tab$
      script_url: https://assets.example.test/tab.js
      body_required: true
      env:
        _compat.$argument: Tabs="{{{Tabs}}}"
"#;
        let bound = crate::bind(yaml, ModuleFormat::Egern, &[("Tabs".into(), "\"1,2,4\"".into())]).unwrap();
        let ir = crate::parse_named(&bound.text, Some(ModuleFormat::Egern), "ml.yaml").unwrap();
        assert_eq!(ir.rewrites.len(), 2);
        assert_eq!(ir.rewrites[0].section, "map local");
        assert!(
            ir.rewrites[0]
                .text
                .contains("data-type=file data=\"https://assets.example.test/home.html\""),
            "{}",
            ir.rewrites[0].text
        );
        assert_eq!(ir.rewrites[1].section, "map local");
        assert!(
            ir.rewrites[1]
                .text
                .contains("data-type=base64 data=\"AAAAAAA=\""),
            "{}",
            ir.rewrites[1].text
        );
        assert_eq!(ir.scripts.len(), 1);
        assert!(
            ir.scripts[0].text.contains(r#"argument="Tabs=\"1,2,4\"""#),
            "{}",
            ir.scripts[0].text
        );
    }

    #[test]
    fn egern_schema_merge_block_scalar_and_compound_flat_rules() {
        let yaml = r#"
name: Schema & Block
description: |
  Example INI snippet:
  [Rule]
  FINAL,DIRECT
manual: |
  Usage example: {{{UNDOCUMENTED}}}
compat_arguments:
  REGION: CN
compat_arguments_schema:
  REGION:
    name: Region Label
    description: Pick region
    options: [CN, SG, US]
rules:
  - and:
      match:
        - ip_cidr: 1.2.3.0/24
          no_resolve: true
        - protocol: UDP
      policy: DIRECT
url_rewrites:
  - match: ^https://a\.test/{{{REGION}}}$ # inline comment
    location: reject
"#;
        assert!(is_egern_yaml(yaml));
        let bound = crate::bind(yaml, ModuleFormat::Egern, &[("REGION".into(), "SG".into())]).unwrap();
        let ir = crate::parse_named(&bound.text, Some(ModuleFormat::Egern), "schema.yaml").unwrap();
        assert_eq!(ir.arguments.len(), 1);
        assert_eq!(ir.arguments[0].kind, "select");
        assert_eq!(ir.arguments[0].options, ["CN", "SG", "US"]);
        assert_eq!(ir.arguments[0].tag.as_deref(), Some("Region Label"));
        assert_eq!(ir.arguments[0].desc.as_deref(), Some("Pick region"));
        assert_eq!(ir.rules, ["AND,((IP-CIDR,1.2.3.0/24,no-resolve),(PROTOCOL,UDP)),DIRECT"]);
        assert!(ir.warnings.is_empty(), "{:?}", ir.warnings);
    }
}
