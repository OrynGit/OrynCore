use crate::{
    syntax::{lex, Token},
    *,
};
pub use oryn_module::Resources;
use oryn_module::{split_top, unquote, ModuleFormat, ModuleIR};
struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    args: BTreeMap<String, Value>,
    depth: usize,
    conditions: usize,
}
impl Parser {
    fn next(&mut self) -> io::Result<Token> {
        let t = self
            .tokens
            .get(self.pos)
            .cloned()
            .ok_or_else(|| invalid("unexpected end of DSL"))?;
        self.pos += 1;
        Ok(t)
    }
    fn eat(&mut self, s: &str) -> bool {
        if matches!(self.tokens.get(self.pos),Some(Token::Word(x)|Token::Sym(x)) if x==s) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn expect(&mut self, s: &str) -> io::Result<()> {
        if self.eat(s) {
            Ok(())
        } else {
            Err(invalid(format!("expected {s}")))
        }
    }
    fn expr(&mut self) -> io::Result<Expr> {
        if self.depth >= 32 { return Err(invalid("DSL nesting exceeds 32")); }
        self.depth += 1;
        let result = self.expr_inner();
        self.depth -= 1;
        result
    }
    fn expr_inner(&mut self) -> io::Result<Expr> {
        match self.next()? {
            Token::Text(s) => {
                for (name, value) in &self.args {
                    if value.is_null() && s.iter().any(|part| matches!(part, TemplatePart::Variable(v) if v == name)) {
                        return Err(invalid(
                            "missing plugin value is only permitted in an argument Object",
                        ));
                    }
                }
                Ok(crate::bound_template(s, &self.args))
            }
            Token::Raw(s) => Ok(Expr::Literal(s.into())),
            Token::Regex(p, f) => Ok(Expr::Regex(Pattern::new(&p, &f)?)),
            Token::Var(v) => {
                if let Some(val) = self.args.get(&v) {
                    if val.is_null() {
                        return Err(invalid(
                            "missing plugin value is only permitted in an argument Object",
                        ));
                    }
                    Ok(Expr::Literal(val.clone()))
                } else {
                    Ok(Expr::Variable(v))
                }
            }
            Token::Word(s) => serde_json::from_str(&s).map(Expr::Literal).map_err(invalid),
            Token::Sym(s) if s == "{" => {
                let mut o = serde_json::Map::new();
                loop {
                    let Token::Var(k) = self.next()? else {
                        return Err(invalid("script argument object requires plugin variables"));
                    };
                    let v = self
                        .args
                        .get(&k)
                        .ok_or_else(|| invalid(format!("undeclared plugin argument {k}")))?;
                    if o.insert(k, v.clone()).is_some() {
                        return Err(invalid("duplicate plugin argument"));
                    }
                    if self.eat("}") {
                        break;
                    }
                    self.expect(",")?;
                }
                Ok(Expr::Literal(Value::Object(o)))
            }
            Token::Sym(s) if s == "[" => {
                let mut xs = vec![];
                if self.eat("]") {
                    return Err(invalid("empty batch array"));
                }
                loop {
                    xs.push(self.expr()?);
                    if self.eat("]") {
                        break;
                    }
                    self.expect(",")?;
                }
                Ok(Expr::Array(xs))
            }
            _ => Err(invalid("invalid expression")),
        }
    }
    fn cond(&mut self) -> io::Result<Condition> {
        let mut a = self.and()?;
        while self.eat("||") {
            a = Condition::Or(Box::new(a), Box::new(self.and()?));
        }
        Ok(a)
    }
    fn and(&mut self) -> io::Result<Condition> {
        let mut a = self.atom()?;
        while self.eat("&&") {
            a = Condition::And(Box::new(a), Box::new(self.atom()?));
        }
        Ok(a)
    }
    fn atom(&mut self) -> io::Result<Condition> {
        self.conditions += 1;
        if self.depth >= 32 || self.conditions > 128 { return Err(invalid("DSL condition depth or count exceeded")); }
        self.depth += 1;
        let result = self.atom_inner();
        self.depth -= 1;
        result
    }
    fn atom_inner(&mut self) -> io::Result<Condition> {
        if self.eat("(") {
            let c = self.cond()?;
            self.expect(")")?;
            return Ok(c);
        }
        let l = self.expr()?;
        if self.eat("==") {
            let r = self.expr()?;
            if matches!(l, Expr::Regex(_) | Expr::Array(_))
                || matches!(r, Expr::Regex(_) | Expr::Array(_))
            {
                return Err(invalid(
                    "equality requires scalar values, not Regex or Array",
                ));
            }
            return Ok(Condition::Eq(l, r));
        }
        self.expect("~=")?;
        if !matches!(
            self.tokens.get(self.pos),
            Some(Token::Regex(..) | Token::Var(_))
        ) {
            return Err(invalid(
                "regex condition requires Regex or string plugin parameter",
            ));
        }
        let r = self.expr()?;
        let p = match r {
            Expr::Regex(p) => p,
            Expr::Literal(Value::String(s)) => Pattern::new(&s, "")?,
            _ => return Err(invalid("regex condition needs regex or string parameter")),
        };
        let name = if self.eat("as") {
            match self.next()? {
                Token::Word(s) => Some(s),
                _ => return Err(invalid("capture needs name")),
            }
        } else {
            None
        };
        Ok(Condition::Match(l, p, name))
    }
}
// 捕获必须在每条成功路径出现，AND 右侧可引用左侧必经捕获。
fn validate_condition(
    c: &Condition,
    response: bool,
    args: &BTreeMap<String, Value>,
) -> io::Result<BTreeMap<String, usize>> {
    use std::collections::BTreeSet;
    fn walk(
        c: &Condition,
        response: bool,
        args: &BTreeMap<String, Value>,
        seen: &mut BTreeSet<String>,
        available: &BTreeMap<String, usize>,
    ) -> io::Result<BTreeMap<String, usize>> {
        let mut out = available.clone();
        match c {
            Condition::Always => {}
            Condition::Eq(a, b) => {
                validate_expr(a, response, available)?;
                validate_expr(b, response, available)?;
            }
            Condition::Match(e, pattern, name) => {
                validate_expr(e, response, available)?;
                if let Some(n) = name {
                    if n.is_empty()
                        || !n.bytes().enumerate().all(|(i, b)| {
                            b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit())
                        })
                    {
                        return Err(invalid("invalid capture identifier"));
                    }
                    if args.contains_key(n) || !seen.insert(n.clone()) {
                        return Err(invalid("duplicate capture or plugin argument conflict"));
                    }
                    out.insert(n.clone(), pattern.capture_count());
                }
            }
            Condition::And(a, b) => {
                let left = walk(a, response, args, seen, available)?;
                return walk(b, response, args, seen, &left);
            }
            Condition::Or(a, b) => {
                let left = walk(a, response, args, seen, available)?;
                let right = walk(b, response, args, seen, available)?;
                return Ok(left.into_iter().filter(|(key, _)| right.contains_key(key)).collect());
            }
        }
        Ok(out)
    }
    walk(c, response, args, &mut BTreeSet::new(), &BTreeMap::new())
}
fn validate_expr(
    e: &Expr,
    response: bool,
    captures: &BTreeMap<String, usize>,
) -> io::Result<()> {
    match e {
        Expr::Variable(v) => {
            let builtin = v == "url"
                || v == "request.method"
                || v.starts_with("request.header[")
                || (response && (v == "response.status" || v.starts_with("response.header[")));
            let capture = v
                .rsplit_once('.')
                .is_some_and(|(n, i)| !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit()) && captures.get(n).is_some_and(|&count| i.parse::<usize>().is_ok_and(|index| index < count)));
            if !builtin && !capture {
                return Err(invalid(format!("unavailable variable or capture {v}")));
            }
        }
        Expr::BoundTemplate(parts) => {
            for part in parts {
                if let TemplatePart::Variable(v) = part {
                    validate_expr(&Expr::Variable(v.clone()), response, captures)?;
                }
            }
        }
        Expr::Array(xs) => {
            for x in xs {
                validate_expr(x, response, captures)?;
            }
        }
        _ => {}
    }
    Ok(())
}
fn literal(e: &Expr) -> io::Result<String> {
    match e {
        Expr::Literal(Value::String(s)) => Ok(s.clone()),
        _ => Err(invalid("expected fixed string")),
    }
}
fn number(e: &Expr) -> io::Result<u16> {
    match e {
        Expr::Literal(v) => v
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| (100..=599).contains(n))
            .ok_or_else(|| invalid("invalid HTTP status")),
        _ => Err(invalid("expected status number")),
    }
}
fn regex(e: &Expr) -> io::Result<Pattern> {
    if let Expr::Regex(p) = e {
        Ok(p.clone())
    } else {
        Err(invalid("expected regex"))
    }
}
fn has_url_guard(c: &Condition) -> bool {
    match c {
        Condition::Match(Expr::Variable(v), _, _) => v == "url",
        Condition::And(a,b) => has_url_guard(a) || has_url_guard(b),
        Condition::Or(a,b) => has_url_guard(a) && has_url_guard(b),
        _ => false,
    }
}
fn url_guard(c: &Condition) -> Option<Pattern> {
    match c {
        Condition::Match(Expr::Variable(v), p, _) if v == "url" => Some(p.clone()),
        Condition::And(a, b) => match (url_guard(a), url_guard(b)) {
            (Some(_), Some(_)) => None,
            (a, b) => a.or(b),
        },
        _ => None,
    }
}
fn mime(s: &str) -> String {
    match s {
        "json" => "application/json",
        "text" | "plain" => "text/plain",
        "html" => "text/html",
        "css" => "text/css",
        "javascript" => "application/javascript",
        "png" => "image/png",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        _ => "application/octet-stream",
    }
    .into()
}
fn load(resources: &Resources, path: &str) -> io::Result<std::sync::Arc<[u8]>> {
    resources.get(path).cloned().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("missing module resource {path}"),
        )
    })
}
fn jq(filter: &str) -> io::Result<Action> {
    Ok(Action::Jq(Rc::new(
        oryn_jq::Program::compile(filter).map_err(invalid)?,
    )))
}
fn load_jq_resource(res: &Resources, path: &str) -> io::Result<Action> {
    let bytes = load(res, path)?;
    let bad_resource = |e: String| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid jq resource: {e}"),
        )
    };
    let source = std::str::from_utf8(&bytes).map_err(|e| bad_resource(e.to_string()))?;
    jq(source).map_err(|e| bad_resource(e.to_string()))
}
fn jq_or_path(raw: &str, res: &Resources) -> io::Result<Action> {
    if let Some((_, rhs)) = raw
        .trim()
        .split_once('=')
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("jq-path"))
    {
        let path = unquote(rhs.trim()).map_err(invalid)?;
        load_jq_resource(res, &path)
    } else {
        jq(raw)
    }
}
fn action(name: &str, args: &[Expr], cond: &Condition, res: &Resources) -> io::Result<Vec<Action>> {
    let short = name
        .strip_prefix("request.")
        .or_else(|| name.strip_prefix("response."))
        .unwrap_or(name);
    fn contains_regex(e: &Expr) -> bool { match e { Expr::Regex(_) => true, Expr::Array(a) => a.iter().any(contains_regex), _ => false } }
    for (i, arg) in args.iter().enumerate() {
        let regex_position = (short == "header.replace" && i == 1) || (short == "body.replace" && i == 0);
        if !regex_position && contains_regex(arg) { return Err(invalid("Regex is only valid in a regex argument")); }
    }
    let counts = match short {
        "url.replace" | "header.del" | "json.delete" | "json.jq" | "json.jq_file" => 1..=1,
        "reject_dict" | "reject_array" | "reject_img" | "reject_tinygif" | "reject_video"
        | "reject_drop" => 0..=1,
        "redirect" | "header.add" | "header.set" | "body.replace" | "json.add" | "json.replace" => {
            2..=2
        }
        "header.replace" => 3..=3,
        "reject" => 0..=2,
        "body.mock" | "body.mock_file" => {
            if name.starts_with("response.") {
                2..=4
            } else {
                2..=3
            }
        }
        _ => return Err(invalid(format!("unsupported rewrite action {name}"))),
    };
    if !counts.contains(&args.len()) {
        return Err(invalid(format!("invalid {name} argument count")));
    }
    if args.iter().any(|a| matches!(a, Expr::Array(_))) {
        if !matches!(
            short,
            "header.add"
                | "header.set"
                | "header.del"
                | "header.replace"
                | "body.replace"
                | "json.add"
                | "json.delete"
                | "json.replace"
        ) {
            return Err(invalid("action does not accept batch arguments"));
        }
        let n = match args.first() {
            Some(Expr::Array(a)) => a.len(),
            _ => return Err(invalid("cannot mix batch and scalar arguments")),
        };
        if n == 0
            || args.iter().any(
                |a| matches!(a,Expr::Array(xs) if xs.iter().any(|v|matches!(v,Expr::Array(_)))),
            )
        {
            return Err(invalid("batch arguments must be nonempty and not nested"));
        }
        if args
            .iter()
            .any(|a| !matches!(a,Expr::Array(xs) if xs.len()==n))
        {
            return Err(invalid("unequal batch arguments"));
        }
        let mut out = vec![];
        for i in 0..n {
            let a = args
                .iter()
                .map(|x| match x {
                    Expr::Array(v) => v[i].clone(),
                    _ => unreachable!(),
                })
                .collect::<Vec<_>>();
            out.extend(action(name, &a, cond, res)?);
        }
        return Ok(out);
    }
    let get = |i: usize| {
        args.get(i)
            .ok_or_else(|| invalid(format!("missing {name} argument {i}")))
    };
    let s = |i| literal(get(i)?);
    let a = match name {
        "url.replace" => Action::Url(
            url_guard(cond).ok_or_else(|| invalid("URL replacement needs mandatory URL regex"))?,
            get(0)?.clone(),
        ),
        "redirect" => Action::Redirect(
            {
                let status = number(get(0)?)?;
                if !matches!(status, 302 | 307) {
                    return Err(invalid("Loon redirect supports 302 or 307"));
                }
                status
            },
            url_guard(cond).ok_or_else(|| invalid("redirect needs mandatory URL regex"))?,
            get(1)?.clone(),
        ),
        "reject" if args.len() == 2 => Action::RejectText(number(get(0)?)?, s(1)?),
        "reject" | "reject_dict" | "reject_array" | "reject_img" | "reject_tinygif"
        | "reject_video" | "reject_drop" => {
            let default_status = match name {
                "reject" => 404,
                "reject_drop" => 0,
                _ => 200,
            };
            let status = if args.is_empty() {
                default_status
            } else {
                number(get(0)?)?
            };
            let kind = match name {
                "reject_tinygif" => "img",
                other => other.strip_prefix("reject_").unwrap_or(""),
            };
            Action::Reject(status, kind.into())
        }
        n if n.ends_with(".header.add") => Action::HeaderAdd(s(0)?, get(1)?.clone()),
        n if n.ends_with(".header.set") => Action::HeaderSet(s(0)?, get(1)?.clone()),
        n if n.ends_with(".header.del") => Action::HeaderDelete(s(0)?),
        n if n.ends_with(".header.replace") => {
            Action::HeaderRegex(s(0)?, regex(get(1)?)?, get(2)?.clone())
        }
        n if n.ends_with(".body.replace") => Action::BodyRegex(regex(get(0)?)?, get(1)?.clone()),
        n if n.ends_with(".json.add") => Action::JsonAdd(s(0)?, loon_json_value(get(1)?)),
        n if n.ends_with(".json.replace") => Action::JsonReplace(s(0)?, loon_json_value(get(1)?)),
        n if n.ends_with(".json.delete") => Action::JsonDelete(s(0)?),
        n if n.ends_with(".json.jq") => jq_or_path(&s(0)?, res)?,
        n if n.ends_with(".json.jq_file") => load_jq_resource(res, &s(0)?)?,
        n if n.ends_with(".body.mock") || n.ends_with(".body.mock_file") => {
            let mut body = if n.ends_with("_file") {
                load(res, &s(1)?)?.to_vec()
            } else {
                s(1)?.into_bytes()
            };
            let response = n.starts_with("response");
            let flag = if response { 3 } else { 2 };
            if args
                .get(flag)
                .is_some_and(|e| !matches!(e, Expr::Literal(Value::Bool(_))))
            {
                return Err(invalid("mock base64 flag must be Boolean"));
            }
            if matches!(args.get(flag), Some(Expr::Literal(Value::Bool(true)))) {
                body = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body)
                    .map_err(|e| if n.ends_with("_file") {
                        io::Error::new(io::ErrorKind::InvalidInput, format!("invalid mock resource: {e}"))
                    } else { invalid(e) })?;
            }
            Action::Mock {
                status: if response {
                    Some(args.get(2).map(number).transpose()?.unwrap_or(200))
                } else {
                    None
                },
                body,
                content_type: mime(&s(0)?),
                headers: vec![],
            }
        }
        _ => return Err(invalid(format!("unsupported rewrite action {name}"))),
    };
    Ok(vec![a])
}
fn loon_json_value(expr: &Expr) -> Expr {
    // Loon DSL 没有对象/数组字面量，模块常以 `"{}"` / `"[]"` 表达 JSON 容器值（如小红书、高德、滴滴去广告）。
    // 仅当静态字符串字面量可解析为 JSON Object/Array 时转换，保留普通字符串和数字字面量语义不变。
    if let Expr::Literal(Value::String(s)) = expr {
        let trimmed = s.trim();
        if (trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        {
            if let Ok(parsed @ (Value::Object(_) | Value::Array(_))) =
                serde_json::from_str::<Value>(trimmed)
            {
                return Expr::Literal(parsed);
            }
        }
    }
    expr.clone()
}

fn loon(
    line: &str,
    args: &BTreeMap<String, Value>,
    res: &Resources,
) -> io::Result<(bool, Condition, Vec<Action>)> {
    let mut p = Parser {
        tokens: lex(line)?,
        pos: 0,
        args: args.clone(),
        depth: 0, conditions: 0,
    };
    let response = p.eat("response");
    if !response {
        p.expect("request")?
    }
    p.expect("if")?;
    let c = p.cond()?;
    p.expect("then")?;
    let captures = validate_condition(&c, response, args)?;
    let mut actions = vec![];
    let mut names = vec![];
    loop {
        let Token::Word(n) = p.next()? else {
            return Err(invalid("expected action"));
        };
        let mut args = vec![];
        if p.eat("(") && !p.eat(")") {
            loop {
                args.push(p.expr()?);
                if p.eat(")") {
                    break;
                }
                p.expect(",")?;
            }
        }
        if (response
            && (n.starts_with("request.")
                || matches!(n.as_str(), "url.replace" | "redirect")))
            || (!response && n.starts_with("response."))
        {
            return Err(invalid("action is not available in this stage"));
        }
        for e in &args {
            validate_expr(e, response, &captures)?;
        }
        names.push(n.clone());
        actions.extend(action(&n, &args, &c, res)?);
        if !p.eat("|") {
            break;
        }
    }
    if p.pos != p.tokens.len() {
        return Err(invalid("unexpected text after rewrite"));
    }
    let mock_count = names
        .iter()
        .filter(|n| matches!(n.as_str(), "response.body.mock" | "response.body.mock_file"))
        .count();
    if mock_count > 0
        && (mock_count != 1
            || names.iter().any(|n| {
                !n.starts_with("response.header.")
                    && !matches!(n.as_str(), "response.body.mock" | "response.body.mock_file")
            }))
    {
        return Err(invalid(
            "response mock only permits response header actions",
        ));
    }
    if mock_count > 0 {
        validate_condition(&c, false, args)?;
    }
    let mock = actions.iter().any(|a| {
        matches!(
            a,
            Action::Mock {
                status: Some(_),
                ..
            }
        )
    });
    Ok((response && !mock, c, actions))
}
fn parse_map_local_fields(rest: &str) -> io::Result<BTreeMap<&str, String>> {
    let mut fields = BTreeMap::new();
    let mut s = rest.trim();
    if s.is_empty() {
        return Err(invalid("incomplete rewrite"));
    }
    while !s.is_empty() {
        let key_end = s
            .find(|c: char| c == '=' || c.is_whitespace())
            .unwrap_or(s.len());
        let k = &s[..key_end];
        let after_key = s[key_end..].trim_start();
        let Some(after_eq) = after_key.strip_prefix('=') else {
            return Err(invalid("Map Local field requires key=value"));
        };
        let val_start = after_eq.trim_start();
        if val_start.is_empty() {
            return Err(invalid("Map Local field requires key=value"));
        }
        let val_end = scan_map_local_value_end(val_start)?;
        let raw_val = &val_start[..val_end];
        if !matches!(k, "data" | "data-type" | "header" | "status-code")
            || fields
                .insert(k, unquote(raw_val).map_err(invalid)?)
                .is_some()
        {
            return Err(invalid("unknown or duplicate Map Local field"));
        }
        s = val_start[val_end..].trim_start();
    }
    Ok(fields)
}

fn scan_map_local_value_end(s: &str) -> io::Result<usize> {
    let Some(first) = s.chars().next() else {
        return Ok(0);
    };
    if matches!(first, '"' | '\'' | '`') {
        // 先按标准引号扫描；若闭合引号后紧跟非空白字符（常见于 `data="{"code": 0}"` 未转义内层 JSON 引号），
        // 再回退到 JSON 括号深度扫描。
        let mut std_end = None;
        let mut escape = false;
        let mut chars = s[first.len_utf8()..].char_indices().peekable();
        while let Some((off, c)) = chars.next() {
            let idx = first.len_utf8() + off;
            if first == '`' {
                if c == '`' {
                    if chars.peek().is_some_and(|(_, nc)| *nc == '`') {
                        chars.next();
                    } else {
                        std_end = Some(idx + 1);
                        break;
                    }
                }
            } else if escape {
                escape = false;
            } else if c == '\\' && first == '"' {
                escape = true;
            } else if c == first {
                std_end = Some(idx + first.len_utf8());
                break;
            }
        }
        if let Some(end) = std_end {
            let tail = &s[end..];
            if tail.is_empty() || tail.starts_with(char::is_whitespace) {
                return Ok(end);
            }
            if first == '"' && matches!(s.as_bytes().get(1), Some(b'{' | b'[')) {
                if let Some(rel_end) = scan_json_container_end(&s[1..]) {
                    let after = 1 + rel_end;
                    if s.as_bytes().get(after) == Some(&b'"') {
                        let json_end = after + 1;
                        let tail = &s[json_end..];
                        if tail.is_empty() || tail.starts_with(char::is_whitespace) {
                            return Ok(json_end);
                        }
                    }
                }
            }
            return Ok(end);
        }
        return Err(invalid("unterminated quoted value"));
    }
    if matches!(first, '{' | '[') {
        if let Some(end) = scan_json_container_end(s) {
            return Ok(end);
        }
    }
    Ok(s.find(char::is_whitespace).unwrap_or(s.len()))
}

fn scan_json_container_end(s: &str) -> Option<usize> {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (off, c) in s.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(off + 1);
                }
            }
            _ => {}
        }
    }
    None
}

fn is_known_script_option_key(raw: &str) -> bool {
    let norm = raw.trim().replace('_', "-");
    matches!(
        norm.as_str(),
        "type"
            | "pattern"
            | "script-path"
            | "requires-body"
            | "binary-body-mode"
            | "binary-body"
            | "full-header-mode"
            | "timeout"
            | "max-size"
            | "tag"
            | "argument"
            | "enable"
            | "enabled"
            | "debug"
            | "control-api"
            | "wake-system"
            | "img-url"
            | "engine"
            | "ability"
            | "cronexp"
            | "event-name"
            | "script-update-interval"
    )
}

fn split_space_separated_script_options(raw: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut cur = raw.trim();
    loop {
        let Some((k, v)) = cur.split_once('=') else {
            if !cur.is_empty() {
                out.push(cur);
            }
            break;
        };
        let norm = k.trim().replace('_', "-");
        let is_scalar = matches!(
            norm.as_str(),
            "type"
                | "requires-body"
                | "binary-body-mode"
                | "binary-body"
                | "full-header-mode"
                | "timeout"
                | "max-size"
                | "enable"
                | "enabled"
                | "debug"
                | "control-api"
                | "wake-system"
                | "script-update-interval"
        );
        let v_trimmed = v.trim_start();
        if !is_scalar || v_trimmed.starts_with(['"', '\'', '`']) {
            out.push(cur);
            break;
        }
        let eq_offset = k.len() + 1 + (v.len() - v_trimmed.len());
        let Some(ws_rel) = v_trimmed.find(char::is_whitespace) else {
            out.push(cur);
            break;
        };
        let split_at = eq_offset + ws_rel;
        let rest = cur[split_at..].trim_start();
        let next_is_known_opt = rest
            .split_once('=')
            .is_some_and(|(nk, _)| !nk.contains(char::is_whitespace) && is_known_script_option_key(nk));
        if next_is_known_opt {
            out.push(cur[..split_at].trim());
            cur = rest;
        } else {
            out.push(cur);
            break;
        }
    }
    out
}

fn decode_base64_lenient(raw: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let cleaned: Cow<'_, str> = if raw.bytes().any(|b| b.is_ascii_whitespace()) {
        Cow::Owned(raw.chars().filter(|c| !c.is_ascii_whitespace()).collect())
    } else {
        Cow::Borrowed(raw)
    };
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, cleaned.as_ref()).or_else(
        |_| base64::Engine::decode(&base64::engine::general_purpose::STANDARD_NO_PAD, cleaned.as_ref()),
    )
}

fn is_legacy_http_stage(tok: &str) -> bool {
    matches!(
        tok,
        "http-request" | "http-response" | "http-request-jq" | "http-response-jq"
    )
}

fn legacy(
    section: &str,
    line: &str,
    dialect: ModuleFormat,
    res: &Resources,
    warnings: &mut Vec<String>,
) -> io::Result<(bool, Condition, Vec<Action>)> {
    let mut v = Vec::new();
    let mut rest = line.trim();
    let first_tok = rest.split_whitespace().next().unwrap_or("");
    let head_count = if is_legacy_http_stage(first_tok) { 2 } else { 1 };
    for _ in 0..head_count {
        if rest.is_empty() {
            return Err(invalid("incomplete rewrite"));
        }
        // `[Map Local]` 的 URL 正则常用双引号包裹（且内部可能含空格），按引号边界取首个词段。
        let end = if let Some(q @ ('"' | '\'')) = rest.chars().next() {
            let mut escape = false;
            let mut found = None;
            for (idx, c) in rest[1..].char_indices() {
                if escape {
                    escape = false;
                } else if c == '\\' && q == '"' {
                    escape = true;
                } else if c == q {
                    found = Some(idx + 2);
                    break;
                }
            }
            found.ok_or_else(|| invalid("unterminated quoted pattern"))?
        } else {
            rest.find(char::is_whitespace).unwrap_or(rest.len())
        };
        v.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    let rest_after_head = rest;
    let is_http_jq = v.first().is_some_and(|w| matches!(*w, "http-request-jq" | "http-response-jq"));
    if !is_http_jq && section != "map local" {
        v.extend(split_top(rest, ' ').map_err(invalid)?);
    }
    if v.len() < 2 && !is_http_jq && section != "map local" {
        return Err(invalid("incomplete rewrite"));
    }
    if is_http_jq && v.len() < 2 {
        return Err(invalid("incomplete rewrite"));
    }
    let mut response = false;
    let mut i = 0;
    if is_legacy_http_stage(v[0]) {
        response = v[0].starts_with("http-response");
        i = 1;
    }
    let raw_pat = v[i]
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| v[i].strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(v[i]);
    let pat = Pattern::new(
        raw_pat,
        if dialect == ModuleFormat::Loon {
            "i"
        } else {
            ""
        },
    )?;
    let c = Condition::Match(Expr::Variable("url".into()), pat.clone(), None);
    i += 1;
    let e = |s: &str| {
        unquote(s)
            .map(|s| Expr::Literal(Value::String(s)))
            .map_err(invalid)
    };
    let mut actions = vec![];
    if is_http_jq {
        // `[Body Rewrite]` 的 `http-response-jq` / `http-request-jq` 在 URL 正则之后的整段都是 jq 表达式，
        // 不能按空格再切分，避免双引号包裹的 JSON 路径（内部含未转义双引号与空格）被截断。
        let raw_jq = rest_after_head.trim();
        if raw_jq.is_empty() {
            return Err(invalid("missing jq filter"));
        }
        let filter = unquote(raw_jq).map_err(invalid)?;
        actions.push(jq_or_path(&filter, res)?);
        return Ok((response, c, actions));
    }
    if section == "body rewrite" {
        let pairs = &v[i..];
        if pairs.len() % 2 != 0 {
            return Err(invalid("body rewrite requires pairs"));
        }
        for p in pairs.chunks(2) {
            actions.push(Action::BodyRegex(Pattern::new(p[0], "m")?, e(p[1])?));
        }
        return Ok((response, c, actions));
    }
    if section == "map local" {
        let fields = parse_map_local_fields(rest_after_head)?;
        let status = fields
            .get("status-code")
            .map(|s| s.parse::<u16>().map_err(invalid))
            .transpose()?
            .unwrap_or(200);
        if !(100..=999).contains(&status) {
            return Err(invalid("invalid Map Local HTTP status"));
        }
        let validate_header = |k: &str, v: &str| -> io::Result<(String, String)> {
            if k.is_empty()
                || !k.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
                })
                || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err(invalid("invalid Map Local header"));
            }
            Ok((k.to_owned(), v.to_owned()))
        };
        let parse_decoded_headers = |decoded: &str| -> Option<Vec<(String, String)>> {
            let mut out = Vec::new();
            let sep = if decoded.contains('\n') { '\n' } else { '|' };
            for line in decoded.split(sep) {
                let line = line.trim_matches('\r').trim();
                if line.is_empty() {
                    continue;
                }
                let (k, v) = line.split_once(':')?;
                out.push(validate_header(k.trim(), v.trim()).ok()?);
            }
            (!out.is_empty()).then_some(out)
        };
        let headers: Vec<(String, String)> = fields
            .get("header")
            .map(|s| {
                if s.contains(':') || s.contains('|') {
                    s.split('|')
                        .map(|p| {
                            let (k, v) = match p.split_once(':') {
                                Some((k, v)) => (k.trim(), v.trim()),
                                None if !p.trim().is_empty() => ("Content-Type", p.trim()),
                                None => return Err(invalid("invalid Map Local header")),
                            };
                            validate_header(k, v)
                        })
                        .collect::<io::Result<Vec<_>>>()
                } else {
                    let trimmed = s.trim();
                    if trimmed.is_empty() {
                        return Err(invalid("invalid Map Local header"));
                    }
                    let decoded = decode_base64_lenient(trimmed)
                        .ok()
                        .and_then(|bytes| String::from_utf8(bytes).ok())
                        .and_then(|text| parse_decoded_headers(&text));
                    if let Some(parsed) = decoded {
                        Ok(parsed)
                    } else {
                        let is_mime = trimmed.split_once('/').is_some_and(|(ty, sub)| {
                            !ty.is_empty()
                                && !sub.is_empty()
                                && !sub.contains('/')
                                && trimmed.bytes().all(|b| {
                                    b.is_ascii_alphanumeric()
                                        || b"!#$%&'*+-.^_`|~/; =".contains(&b)
                                })
                        });
                        if !is_mime {
                            warnings.push(format!(
                                "Map Local bare header `{trimmed}` treated as Content-Type (legacy fallback)"
                            ));
                        }
                        Ok(vec![validate_header("Content-Type", trimmed)?])
                    }
                }
            })
            .transpose()?
            .unwrap_or_default();
        let data = fields.get("data").cloned().unwrap_or_default();
        let kind = fields
            .get("data-type")
            .map(String::as_str)
            .unwrap_or("file");
        let body = match kind {
            "text" => data.into_bytes(),
            "base64" => decode_base64_lenient(&data).map_err(invalid)?,
            "file" => load(res, &data)?.to_vec(),
            "tiny-gif" => return Ok((false, c, vec![Action::Reject(200, "img".into())])),
            _ => return Err(invalid("unknown map local type")),
        };

        return Ok((
            false,
            c,
            vec![Action::Mock {
                status: Some(status),
                body,
                content_type: mime(if kind == "text" { "text" } else { "binary" }),
                headers,
            }],
        ));
    }
    if i >= v.len() {
        return Err(invalid("rewrite has no action"));
    }
    let is_url_rewrite_op = |s: &str| {
        matches!(
            s.to_ascii_lowercase().replace('_', "-").as_str(),
            "header"
                | "301"
                | "302"
                | "307"
                | "308"
                | "reject"
                | "reject-drop"
                | "reject-no-drop"
                | "reject-200"
                | "reject-dict"
                | "reject-array"
                | "reject-img"
                | "reject-tinygif"
                | "reject-video"
        )
    };
    let (op, params) = if matches!(section, "url rewrite" | "rewrite")
        && v.get(i).is_some_and(|w| w.eq_ignore_ascii_case("url"))
        && v.get(i + 1).is_some_and(|w| is_url_rewrite_op(w))
    {
        // Quantumult X / 社区转换写法：`^regex url reject-200` 或 `^regex url 302 https://target`
        (v[i + 1], v[i + 2..].to_vec())
    } else if matches!(section, "url rewrite" | "rewrite")
        && v.len() == i + 2
        && is_url_rewrite_op(v[i + 1])
    {
        // 三段式 URL Rewrite（Surge `[URL Rewrite]` 与 Loon `[Rewrite]` 通用）：`^regex <target-or-dash> <op>`
        (v[i + 1], vec![v[i]])
    } else if section == "url rewrite" && dialect != ModuleFormat::Loon {
        if v.len() > i + 2 {
            return Err(invalid("unexpected URL rewrite trailing fields"));
        }
        if v.len() == i + 1 && is_url_rewrite_op(v[i]) {
            (v[i], vec![])
        } else {
            (v.get(i + 1).copied().unwrap_or("header"), vec![v[i]])
        }
    } else {
        (v[i], v[i + 1..].to_vec())
    };
    let op_norm = op.to_ascii_lowercase().replace('_', "-");
    let op = if let Some(s) = op_norm.strip_prefix("response-") {
        response = true;
        s
    } else if let Some(s) = op_norm.strip_prefix("request-") {
        s
    } else {
        op_norm.as_str()
    };
    match op {
        "header" => {
            let target = e(params.first().ok_or_else(|| invalid("missing URL"))?)?;
            if matches!(&target, Expr::Literal(Value::String(s)) if s.contains("{{{GATEWAY_ADDRESS}}}"))
            {
                warnings.push(
                    "rewrite target contains {{{GATEWAY_ADDRESS}}}, which is not expanded in OrynCore HTTP inspection".into(),
                );
            }
            actions.push(Action::Url(pat, target));
        }
        "302" | "307" | "301" | "308" => {
            let target = e(params.first().ok_or_else(|| invalid("missing redirect"))?)?;
            if matches!(&target, Expr::Literal(Value::String(s)) if s.contains("{{{GATEWAY_ADDRESS}}}"))
            {
                warnings.push(
                    "redirect target contains {{{GATEWAY_ADDRESS}}}, which is not expanded in OrynCore HTTP inspection".into(),
                );
            }
            actions.push(Action::Redirect(op.parse().unwrap(), pat, target));
        }
        "reject" | "reject-no-drop" | "reject-drop" | "reject-200" | "reject-dict"
        | "reject-array" | "reject-img" | "reject-tinygif" | "reject-video" => {
            let kind = match op {
                "reject" | "reject-no-drop" => "",
                "reject-tinygif" => "img",
                other => other.strip_prefix("reject-").unwrap_or(""),
            };
            actions.push(Action::Reject(
                match op {
                    "reject" | "reject-no-drop" => 404,
                    "reject-drop" => 0,
                    _ => 200,
                },
                kind.into(),
            ));
        }
        "mock-response-body" | "mock-request-body" => {
            let mut fields = BTreeMap::new();
            for p in params {
                if let Some((k, v)) = p.split_once('=') {
                    fields.insert(k, unquote(v).map_err(invalid)?);
                }
            }
            let mut body = if let Some(path) = fields.get("data-path") {
                load(res, path)?.to_vec()
            } else {
                fields.get("data").cloned().unwrap_or_default().into_bytes()
            };
            if fields
                .get("mock-data-is-base64")
                .is_some_and(|v| v == "true")
            {
                body = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, body)
                    .map_err(|e| if fields.contains_key("data-path") {
                        io::Error::new(io::ErrorKind::InvalidInput, format!("invalid mock resource: {e}"))
                    } else { invalid(e) })?;
            }
            let status = if op == "mock-response-body" {
                let code = fields
                    .get("status-code")
                    .map(|v| v.parse::<u16>().map_err(invalid))
                    .transpose()?
                    .unwrap_or(200);
                if !(100..=999).contains(&code) {
                    return Err(invalid("invalid mock HTTP status"));
                }
                Some(code)
            } else {
                None
            };
            actions.push(Action::Mock {
                status,
                body,
                content_type: mime(
                    fields
                        .get("data-type")
                        .map(String::as_str)
                        .unwrap_or("text"),
                ),
                headers: vec![],
            });
            response = false;
        }
        "body-json-jq" => {
            let first = *params.first().ok_or_else(|| invalid("missing jq"))?;
            let raw = if first.eq_ignore_ascii_case("jq-path") && params.get(1) == Some(&"=") {
                let p = *params.get(2).ok_or_else(|| invalid("missing jq"))?;
                format!("jq-path={p}")
            } else {
                unquote(first).map_err(invalid)?
            };
            actions.push(jq_or_path(&raw, res)?);
        }
        "header-del" | "body-json-del" => {
            for x in params {
                actions.push(if op == "header-del" {
                    Action::HeaderDelete(x.into())
                } else {
                    Action::JsonDelete(x.into())
                })
            }
        }
        "header-add" | "header-replace" | "body-json-add" | "body-json-replace"
        | "body-replace-regex" => {
            // Surge `[Header Rewrite]` 的 `header-add` / `header-replace` 每行只改写单个请求/响应头，
            // 未加引号的头值允许含空格（如 User-Agent）。
            if section == "header rewrite"
                && matches!(op, "header-add" | "header-replace")
                && params.len() > 2
            {
                let joined = params[1..].join(" ");
                let val = e(&joined)?;
                actions.push(if op == "header-add" {
                    Action::HeaderAdd(params[0].into(), val)
                } else if dialect != ModuleFormat::Loon {
                    Action::HeaderReplace(params[0].into(), val)
                } else {
                    Action::HeaderSet(params[0].into(), val)
                });
            } else {
                if params.len() % 2 != 0 {
                    return Err(invalid("rewrite requires pairs"));
                }
                for p in params.chunks(2) {
                    actions.push(match op {
                        "header-add" => Action::HeaderAdd(p[0].into(), e(p[1])?),
                        "header-replace" => {
                            let val = e(p[1])?;
                            if dialect != ModuleFormat::Loon {
                                Action::HeaderReplace(p[0].into(), val)
                            } else {
                                Action::HeaderSet(p[0].into(), val)
                            }
                        }
                        "body-replace-regex" => Action::BodyRegex(Pattern::new(p[0], "")?, e(p[1])?),
                        "body-json-add" | "body-json-replace" => {
                            let json_val = if p[1].starts_with(['\'', '`']) {
                                let unq = unquote(p[1]).map_err(invalid)?;
                                serde_json::from_str(&unq).unwrap_or(Value::String(unq))
                            } else {
                                serde_json::from_str(p[1]).unwrap_or_else(|_| {
                                    Value::String(unquote(p[1]).unwrap_or_else(|_| p[1].into()))
                                })
                            };
                            if op == "body-json-add" {
                                Action::JsonAdd(p[0].into(), Expr::Literal(json_val))
                            } else {
                                Action::JsonReplace(p[0].into(), Expr::Literal(json_val))
                            }
                        }
                        _ => unreachable!(),
                    });
                }
            }
        }
        "header-replace-regex" => {
            if params.len() % 3 != 0 {
                return Err(invalid("header regex requires triples"));
            }
            for p in params.chunks(3) {
                actions.push(Action::HeaderRegex(
                    p[0].into(),
                    Pattern::new(p[1], "")?,
                    e(p[2])?,
                ));
            }
        }
        _ => return Err(invalid(format!("unsupported legacy action {op}"))),
    }
    Ok((response, c, actions))
}
pub fn compile_module(
    m: &ModuleIR,
    overrides: &BTreeMap<String, String>,
    res: &Resources,
) -> io::Result<Plan> {
    compile_module_with_policies(m, overrides, res, &[])
}

/// 同 [`compile_module`]，`policy_map` 是模块配置的 `policy-map`：`[Rule]` 的 URL-REGEX
/// 策略经映射后为拒绝类时同样编译为拒绝重写，与配置合并（`oryn-config`）的判断一致。
pub fn compile_module_with_policies(
    m: &ModuleIR,
    overrides: &BTreeMap<String, String>,
    res: &Resources,
    policy_map: &[(String, String)],
) -> io::Result<Plan> {
    compile_module_with_limits(m, overrides, res, policy_map, InspectLimits::default())
}

/// 同 [`compile_module_with_policies`]，允许按运行档位指定脚本与正文限额。
pub fn compile_module_with_limits(
    m: &ModuleIR,
    overrides: &BTreeMap<String, String>,
    res: &Resources,
    policy_map: &[(String, String)],
    limits: InspectLimits,
) -> io::Result<Plan> {
    if let Some(warning) = m
        .warnings
        .iter()
        .find(|w| w.contains("invalid argument declaration:"))
    {
        return Err(invalid(warning.clone()));
    }
    if m.meta.module_type.as_deref() == Some("parser") {
        return Err(invalid("Loon resource parser plugins are not implemented"));
    }
    let mut args = BTreeMap::new();
    let mut arg_types = BTreeMap::new();
    for a in &m.arguments {
        let raw = overrides
            .get(&a.name)
            .cloned()
            .or_else(|| a.default.clone());
        let ty = a
            .typed
            .as_deref()
            .unwrap_or(if a.kind == "switch" {
                "boolean"
            } else {
                "string"
            })
            .to_ascii_lowercase();
        arg_types.insert(a.name.clone(), ty.clone());
        let v = match raw {
            None => Value::Null,
            Some(raw) => match ty.as_str() {
                "string" => Value::String(raw),
                "number" | "boolean" => {
                    let v: Value = serde_json::from_str(&raw).map_err(invalid)?;
                    if (ty == "number" && !v.is_number()) || (ty == "boolean" && !v.is_boolean()) {
                        return Err(invalid(format!("argument {} requires {ty}", a.name)));
                    }
                    v
                }
                _ => return Err(invalid(format!("unknown argument type {ty}"))),
            },
        };
        args.insert(a.name.clone(), v);
    }
    let mut plan = Plan {
        max_body: limits.max_body,
        ..Plan::default()
    };
    for r in &m.rewrites {
        let mut rw_warnings = Vec::new();
        let compiled = if r.text.starts_with("request if ") || r.text.starts_with("response if ") {
            loon(&r.text, &args, res)
        } else {
            legacy(&r.section, &r.text, m.format, res, &mut rw_warnings)
        };
        plan.warnings.extend(
            rw_warnings
                .into_iter()
                .map(|w| format!("{}:{}: {w}", r.source.name, r.source.line)),
        );
        // 行语法/参数与缺失资源隔离；资源内容验证使用独立错误种类，不吞整模块错误。
        let (response, condition, actions) = match compiled {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), io::ErrorKind::InvalidData | io::ErrorKind::Unsupported | io::ErrorKind::NotFound) => {
                plan.warnings.push(format!(
                    "{}:{}: rewrite skipped: {e}",
                    r.source.name, r.source.line
                ));
                continue;
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}:{}: {e}", r.source.name, r.source.line))),
        };
        let rule = CompiledRule {
            condition,
            actions,
            dialect: m.format,
            source: format!("{}:{}", r.source.name, r.source.line),
        };
        if response {
            plan.response.push(rule)
        } else {
            plan.request.push(rule)
        }
    }
    // 模块 `[Rule]` 里的 URL-REGEX 拒绝规则：Router 只看到主机名，改由 HTTP 检查按 URL 拒绝
    // （明文 HTTP 与 MITM 主机）。其他策略的 URL-REGEX 由配置合并给出不支持的警告。
    for rule in &m.rules {
        let Ok(fields) = oryn_module::split_top(rule, ',') else {
            continue;
        };
        let fields: Vec<_> = fields.iter().map(|f| f.trim()).collect();
        if fields.len() < 3 || !fields[0].eq_ignore_ascii_case("URL-REGEX") {
            continue;
        }
        let policy = policy_map
            .iter()
            .find(|(k, _)| k == fields[2])
            .map_or(fields[2], |(_, v)| v.as_str());
        let Some((status, kind)) = oryn_module::reject_status(policy) else {
            continue;
        };
        // 引号只是包裹，正则里的反斜杠原样保留。
        let raw = fields[1]
            .strip_prefix('"')
            .and_then(|p| p.strip_suffix('"'))
            .unwrap_or(fields[1]);
        let flags = if m.format == ModuleFormat::Loon {
            "i"
        } else {
            ""
        };
        let pattern = Pattern::new(raw, flags);
        match pattern {
            Ok(pat) => plan.request.push(CompiledRule {
                condition: Condition::Match(Expr::Variable("url".into()), pat, None),
                actions: vec![Action::Reject(status, kind.into())],
                dialect: m.format,
                source: rule.clone(),
            }),
            Err(e) => plan
                .warnings
                .push(format!("module rule `{rule}` skipped: {e}")),
        }
    }
    let mut module_env = BTreeMap::new();
    if m.format == ModuleFormat::Egern {
        for a in &m.arguments {
            if let Some(val) = overrides.get(&a.name).or(a.default.as_ref()) {
                module_env.insert(a.name.clone(), val.clone());
            }
        }
    }
    for script in &m.scripts {
        let mut warnings = Vec::new();
        let result = script_rule(
            &script.text,
            m.format,
            &args,
            &arg_types,
            res,
            limits,
            &mut warnings,
        );
        let script_name = result.as_ref().map(|rule| rule.name.as_str()).unwrap_or("<invalid>");
        plan.warnings.extend(warnings.into_iter().map(|w| format!("{}:{}: script {script_name}: {w}", script.source.name, script.source.line)));
        match result {
            // 仅在脚本确实触发超时/正文上限截断或跳过时写入告警；符合限额的正常脚本不再逐条刷屏。
            Ok(mut rule) => {
                if !module_env.is_empty() || !script.env.is_empty() {
                    let mut merged = module_env.clone();
                    for (k, v) in &script.env {
                        merged.insert(k.clone(), v.clone());
                    }
                    rule.env = std::sync::Arc::new(merged);
                }
                plan.scripts.push(rule);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::Unsupported | io::ErrorKind::NotFound
                ) =>
            {
                plan.warnings.push(format!(
                    "{}:{}: script skipped: {e}",
                    script.source.name, script.source.line
                ))
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}:{}: {e}", script.source.name, script.source.line))),
        }
    }
    plan.share_jq_programs();
    Ok(plan)
}

fn condition_has_capture(c: &Condition) -> bool {
    match c {
        Condition::Match(_, _, n) => n.is_some(),
        Condition::And(a, b) | Condition::Or(a, b) => {
            condition_has_capture(a) || condition_has_capture(b)
        }
        _ => false,
    }
}
fn resolve_loon_script_var(
    key: &str,
    display_key: &str,
    name: &str,
    args: &BTreeMap<String, Value>,
    arg_types: &BTreeMap<String, String>,
    default_timeout: u64,
    warnings: &mut Vec<String>,
) -> io::Result<Value> {
    let expected = if key == "timeout" { "number|string" } else { "boolean" };
    let ty = arg_types.get(name).map(String::as_str);
    let ok_ty = if key == "timeout" {
        matches!(ty, Some("number" | "string"))
    } else {
        ty == Some("boolean")
    };
    if !ok_ty {
        return Err(invalid(format!(
            "script option {display_key} requires a declared {expected} argument: {name}"
        )));
    }
    match args.get(name) {
        Some(Value::Null) => {
            let default = match key {
                "enable" => Value::Bool(true),
                "debug" => Value::Bool(false),
                _ => Value::from(default_timeout),
            };
            warnings.push(format!(
                "script option {display_key}: missing argument {name}; using Oryn default {default}"
            ));
            Ok(default)
        }
        Some(v) => Ok(v.clone()),
        None => Err(invalid(format!("undeclared plugin argument {name}"))),
    }
}

fn script_rule(
    line: &str,
    dialect: ModuleFormat,
    args: &BTreeMap<String, Value>,
    arg_types: &BTreeMap<String, String>,
    resources: &Resources,
    limits: InspectLimits,
    warnings: &mut Vec<String>,
) -> io::Result<ScriptRule> {
    let mut options = BTreeMap::<String, String>::new();
    let mut argument = Value::Null;
    let dsl = line.starts_with("request if ")
        || line.starts_with("response if ")
        || line.contains(" then script(");
    let (name, kind, condition, path) = if dsl {
        let mut p = Parser {
            tokens: lex(line)?,
            pos: 0,
            args: args.clone(),
            depth: 0, conditions: 0,
        };
        let kind = if p.eat("response") {
            "http-response"
        } else if p.eat("request") {
            "http-request"
        } else if p.eat("cron") {
            let e = p.expr()?;
            if !matches!(&e, Expr::Literal(Value::String(_))) {
                return Err(invalid("cron requires a bound string value"));
            }
            options.insert("cronexp".into(), literal(&e)?);
            "cron"
        } else if p.eat("network-changed") {
            options.insert("event-name".into(), "network-changed".into());
            "event"
        } else if p.eat("engine-started") {
            options.insert("event-name".into(), "engine-started".into());
            "event"
        } else if p.eat("profile-reloaded") {
            options.insert("event-name".into(), "profile-reloaded".into());
            "event"
        } else {
            p.expect("generic")?;
            "generic"
        };
        let cond = if p.eat("if") {
            p.cond()?
        } else {
            Condition::Always
        };
        p.expect("then")?;
        p.expect("script")?;
        p.expect("(")?;
        if !matches!(p.tokens.get(p.pos), Some(Token::Raw(_)))
            && !matches!(p.tokens.get(p.pos), Some(Token::Text(s)) if s.iter().all(|p| matches!(p, TemplatePart::Literal(_))))
        {
            return Err(invalid("script path must be a fixed non-template string"));
        }
        let captures = validate_condition(&cond, kind == "http-response", args)?;
        if !captures.is_empty() || condition_has_capture(&cond) {
            return Err(invalid("script conditions cannot capture"));
        }
        if kind == "http-response" && !has_url_guard(&cond) {
            return Err(invalid("response script requires mandatory URL guard"));
        }
        let path = literal(&p.expr()?)?;
        if p.eat(",") {
            let e = p.expr()?;
            validate_expr(&e, kind == "http-response", &captures)?;
            argument = match e {
                Expr::Literal(v) => v,
                _ => return Err(invalid("unsupported script argument expression")),
            };
        }
        p.expect(")")?;
        if p.eat("with") {
            loop {
                let Token::Word(k) = p.next()? else {
                    return Err(invalid("script option name"));
                };
                p.expect("=")?;
                let key = k.replace('_', "-");
                let token = p.tokens.get(p.pos).cloned();
                if matches!(key.as_str(), "tag" | "img-url" | "requires-body" | "binary-body-mode")
                    && (matches!(&token, Some(Token::Var(_)))
                        || matches!(&token, Some(Token::Text(parts)) if parts.iter().any(|part| !matches!(part, TemplatePart::Literal(_))))) {
                    return Err(invalid(format!("script option {k} must be static (no variables or templates)")));
                }
                let v = if dialect == ModuleFormat::Loon
                    && matches!(key.as_str(), "enable" | "timeout" | "debug")
                {
                    if let Some(Token::Var(name)) = token {
                        let resolved = resolve_loon_script_var(
                            &key,
                            &k,
                            &name,
                            args,
                            arg_types,
                            limits.default_timeout,
                            warnings,
                        )?;
                        p.pos += 1;
                        Expr::Literal(resolved)
                    } else {
                        p.expr()?
                    }
                } else {
                    p.expr()?
                };
                let known = matches!(
                    key.as_str(),
                    "enable"
                        | "debug"
                        | "control-api"
                        | "requires-body"
                        | "binary-body-mode"
                        | "full-header-mode"
                        | "wake-system"
                        | "timeout"
                        | "max-size"
                        | "tag"
                        | "img-url"
                        | "engine"
                        | "ability"
                        | "script-update-interval"
                );
                if !known {
                    warnings.push(format!("unknown script option {k} ignored"));
                    if !p.eat(",") {
                        break;
                    }
                    continue;
                }
                let valid = match key.as_str() {
                    "enable" | "debug" | "control-api" | "requires-body" | "binary-body-mode"
                    | "full-header-mode" | "wake-system" => matches!(&v, Expr::Literal(Value::Bool(_))),
                    "timeout" | "script-update-interval" => {
                        matches!(&v, Expr::Literal(Value::Number(_) | Value::String(_)))
                    }
                    "max-size" => {
                        matches!(&v, Expr::Literal(Value::Number(n)) if n.as_i64().is_some_and(|n| n == -1 || n >= 0))
                    }
                    "tag" | "img-url" | "engine" | "ability" => {
                        matches!(&v, Expr::Literal(Value::String(_)))
                    }
                    _ => unreachable!(),
                };
                if !valid {
                    return Err(invalid(format!("invalid script option {k}")));
                }
                let Expr::Literal(v) = v else {
                    return Err(invalid("script option must be bound value"));
                };
                if options.insert(key, string(v)).is_some() {
                    return Err(invalid("duplicate script option"));
                }
                if !p.eat(",") {
                    break;
                }
            }
        }
        if p.pos != p.tokens.len() {
            return Err(invalid("trailing script options"));
        }
        (path.clone(), kind.to_owned(), cond, path)
    } else {
        let legacy = line.starts_with("http-")
            || line.starts_with("cron ")
            || line.starts_with("generic ")
            || line.starts_with("network-changed ")
            || line.starts_with("engine-started ")
            || line.starts_with("profile-reloaded ");
        let (name, body) = if legacy {
            ("", line)
        } else {
            line.split_once('=').unwrap_or(("", line))
        };
        let body = if legacy {
            let tokens = split_top(body, ' ').map_err(invalid)?;
            if tokens.len() < 2 {
                return Err(invalid("incomplete script"));
            }
            let is_event = matches!(
                tokens[0],
                "network-changed" | "engine-started" | "profile-reloaded"
            );
            options.insert(
                "type".into(),
                if is_event {
                    "event".into()
                } else {
                    tokens[0].into()
                },
            );
            if tokens[0].starts_with("http-") {
                options.insert("pattern".into(), tokens[1].into());
            }
            if tokens[0] == "cron" {
                options.insert("cronexp".into(), unquote(tokens[1]).map_err(invalid)?);
            }
            if is_event {
                options.insert("event-name".into(), tokens[0].into());
            }
            // 类型与 pattern / cron 之后的全部内容都是选项，`requires-body`、`tag` 等可能写在
            // `script-path=` 之前，不能只取 script-path 之后的部分。
            let skip = if tokens[0].starts_with("http-") || tokens[0] == "cron" {
                2
            } else {
                1
            };
            tokens[skip.min(tokens.len())..].join(" ")
        } else {
            body.to_owned()
        };
        let mut last_key: Option<String> = None;
        let mut unquoted_argument_active = false;
        for raw_item in split_top(&body, ',').map_err(invalid)? {
            for item in split_space_separated_script_options(raw_item) {
                if let Some((k, v)) = item.split_once('=') {
                    if unquoted_argument_active && !is_known_script_option_key(k) {
                        if let Some(existing) = options.get_mut("argument") {
                            existing.push(',');
                            existing.push_str(item);
                        }
                        continue;
                    }
                    let mut key = k.trim().replace('_', "-");
                    if key == "enabled" {
                        key = "enable".into();
                    } else if key == "binary-body" {
                        key = "binary-body-mode".into();
                    }
                    let v_trimmed = v.trim();
                    let mut value = unquote(v_trimmed).map_err(invalid)?;
                    if dialect == ModuleFormat::Loon && matches!(key.as_str(), "enable" | "timeout" | "debug") {
                        if let Some(name) = value
                            .strip_prefix("${")
                            .or_else(|| value.strip_prefix('{'))
                            .and_then(|v| v.strip_suffix('}'))
                        {
                            value = string(resolve_loon_script_var(
                                &key,
                                &key,
                                name,
                                args,
                                arg_types,
                                limits.default_timeout,
                                warnings,
                            )?);
                        }
                    }
                    unquoted_argument_active =
                        key == "argument" && !v_trimmed.starts_with(['"', '\'', '`']);
                    last_key = Some(key.clone());
                    if options.insert(key.clone(), value).is_some() {
                        warnings.push(format!("duplicate script option {key}; using last value"));
                    }
                } else if let Some(prev) = last_key.as_deref().filter(|k| {
                    matches!(*k, "cronexp" | "argument" | "pattern" | "tag")
                }) {
                    // 未加引号的 `cronexp=0 8,20 * * *` 或 `argument=a,b` 在逗号处被切开，重新拼回前一项。
                    if let Some(existing) = options.get_mut(prev) {
                        existing.push(',');
                        existing.push_str(item);
                    }
                } else {
                    return Err(invalid("script option requires key=value"));
                }
            }
        }
        let kind = options
            .get("type")
            .cloned()
            .unwrap_or_else(|| "generic".into());
        let cond = if let Some(pattern) = options.get("pattern") {
            Condition::Match(
                Expr::Variable("url".into()),
                Pattern::new(
                    pattern,
                    if dialect == ModuleFormat::Loon {
                        "i"
                    } else {
                        ""
                    },
                )?,
                None,
            )
        } else {
            Condition::Always
        };
        let path = options
            .get("script-path")
            .cloned()
            .ok_or_else(|| invalid("missing script-path"))?;
        if let Some(a) = options.get("argument") {
            argument = Value::String(a.clone());
        }
        (name.trim().to_owned(), kind, cond, path)
    };
    if !matches!(
        kind.as_str(),
        "http-request" | "http-response" | "generic" | "cron" | "event"
    ) {
        return Err(unsupported(format!(
            "script kind {kind} is not supported by OrynCore"
        )));
    }
    if kind == "event" {
        let event_name = options.get("event-name").map(String::as_str);
        if !matches!(
            event_name,
            Some("network-changed" | "engine-started" | "profile-reloaded")
        ) {
            let label = event_name.unwrap_or("<missing>");
            warnings.push(format!(
                "event-name `{label}` has no runtime trigger in OrynCore and will not execute"
            ));
        }
    }
    for (k, v) in &options {
        match k.as_str() {
            "enable" | "debug" | "control-api" | "requires-body" | "binary-body-mode"
            | "full-header-mode" | "wake-system" => {
                if !matches!(v.as_str(), "true" | "false" | "1" | "0") {
                    return Err(invalid(format!("invalid script option {k}")));
                }
            }
            "timeout" | "max-size" | "type" | "pattern" | "script-path" | "argument" | "tag"
            | "engine" | "ability" | "cronexp" | "event-name" | "img-url"
            | "script-update-interval" => {}
            _ => {
                // 模块生态的选项集持续演进，未知选项降级为警告而非丢弃整条脚本。
                warnings.push(format!("unknown script option {k} ignored"));
            }
        }
    }
    if dialect == ModuleFormat::Loon
        && ((!dsl && path.contains("${"))
            || (kind == "http-response" && !has_url_guard(&condition)))
    {
        return Err(invalid(
            "Loon script requires fixed path and response URL guard",
        ));
    }
    if kind == "cron" && options.get("cronexp").is_some_and(|v| v.contains("${")) {
        return Err(invalid("cron requires a bound string value; unresolved variables are not supported"));
    }
    // `ability=http-client-policy` 声明脚本可以指定出口。运行时本来就认 `$httpClient` 的
    // `policy`，以及请求脚本 `$done` 的 `policy` / `X-Surge-Policy`。
    if let Some(ability) = options.get("ability") {
        for part in ability.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if part != "http-client-policy" {
                warnings.push(format!("script ability {part} has no effect"));
            }
        }
    }
    // `engine=webview` 只是 Surge 的执行引擎偏好；脚本仍按同一 API 在隔离运行时中执行。
    // `wake-system` 依赖 iOS 后台唤醒调度，降级为警告并保留脚本运行。
    if options
        .get("wake-system")
        .is_some_and(|s| s == "true" || s == "1")
    {
        warnings.push(
            "script option wake-system is unsupported by Oryn runtime and has no effect".into(),
        );
    }
    for key in ["tag", "img-url", "requires-body", "binary-body-mode"] {
        // DSL已在原token上检查；raw字符串的字面量${...}不能再次被当模板。
        if !dsl && options.get(key).is_some_and(|v| v.contains("${")) {
            return Err(invalid(format!("script option {key} must be static (no variables or templates)")));
        }
    }
    for key in ["debug", "img-url", "control-api"] {
        if options.contains_key(key) {
            warnings.push(format!("script option {key} is unsupported by Oryn runtime and has no effect"));
        }
    }
    // 验证后仅做显式转换，不能把小数/字符串解析失败偷偷回退到默认值。
    let max_timeout: u64 = if matches!(kind.as_str(), "http-request" | "http-response") {
        limits.http_max_timeout
    } else {
        limits.bg_max_timeout
    };
    let timeout = match options.get("timeout") {
        None => limits.default_timeout,
        Some(raw) => {
            let seconds = raw.parse::<f64>().map_err(|_| invalid("timeout requires a finite positive number"))?;
            if !seconds.is_finite() || seconds <= 0.0 {
                return Err(invalid("timeout requires a finite positive number"));
            }
            let bounded = seconds.ceil().clamp(1.0, max_timeout as f64) as u64;
            if seconds != bounded as f64 {
                warnings.push(format!("script timeout {raw}s rounded up and capped to Oryn limit: {bounded}s (maximum {max_timeout}s)"));
            }
            bounded
        }
    };
    let max_size = match options.get("max-size") {
        None => limits.max_body,
        Some(raw) => match raw.parse::<i64>() {
            Ok(-1) => {
                warnings.push(format!(
                    "script max-size {raw} capped to Oryn limit: {} bytes",
                    limits.max_body
                ));
                limits.max_body
            }
            Ok(0) => limits.max_body,
            Ok(n) if n > 0 => {
                let n = usize::try_from(n).unwrap_or(usize::MAX);
                if n > limits.max_body {
                    warnings.push(format!(
                        "script max-size {raw} capped to Oryn limit: {} bytes",
                        limits.max_body
                    ));
                    limits.max_body
                } else {
                    n
                }
            }
            _ => return Err(invalid("invalid script option max-size")),
        },
    };
    // 源码/字节资源验证绝不能降级为行语法 warning。
    let resource_error = |e: io::Error| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid script resource {path}: {e}"));
    let code = crate::ScriptCode::new(load(resources, &path)?).map_err(resource_error)?;
    oryn_script::validate(code.as_str()).map_err(|e| {
        // 预算不足仍只跳过该脚本；真正源码损坏才保留整模块快照回退。
        if e.kind() == io::ErrorKind::Unsupported { e } else { resource_error(e) }
    })?;
    let boolean = |k: &str| {
        options
            .get(k)
            .is_some_and(|s| matches!(s.as_str(), "true" | "1"))
    };
    Ok(ScriptRule {
        enabled: options
            .get("enable")
            .is_none_or(|v| v != "false" && v != "0"),
        event: options.get("event-name").cloned(),
        cron: options.get("cronexp").cloned(),
        name: options.get("tag").cloned().unwrap_or(name),
        kind,
        condition,
        source: path,
        code,
        argument,
        env: Default::default(),
        requires_body: boolean("requires-body"),
        binary: boolean("binary-body-mode"),
        full_headers: boolean("full-header-mode"),
        max_size,
        timeout,
        dialect,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn ability_keeps_the_script_and_bare_header_is_content_type() {
        let text = "\
[Map Local]
^http://ad\\.test/ data-type=text data=\"{}\" header=\"application/json\"
[Script]
ad = type=http-request, pattern=^http://ad\\.test/, ability=http-client-policy, script-path=a.js
other = type=http-request, pattern=^http://ad\\.test/x, ability=dns, script-path=a.js
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Surge)).unwrap();
        let mut resources = Resources::new();
        resources.insert("a.js".into(), Arc::<[u8]>::from(&b"$done({});"[..]));
        let plan = compile_module(&ir, &BTreeMap::new(), &resources).unwrap();
        assert_eq!(plan.scripts.len(), 2, "{:?}", plan.warnings);
        assert!(plan.warnings.iter().any(|w| w.contains("ability dns")), "{:?}", plan.warnings);
        assert!(plan.warnings.iter().all(|w| !w.contains("skipped")), "{:?}", plan.warnings);
        assert!(
            plan.warnings.iter().all(|w| !w.contains("legacy fallback")),
            "standard MIME bare header should not warn: {:?}",
            plan.warnings
        );
        let Action::Mock { headers, body, .. } = &plan.request[0].actions[0] else { panic!("expected map local") };
        assert_eq!(headers, &[("Content-Type".into(), "application/json".into())]);
        assert_eq!(body, b"{}");
        let mut message = Message {
            url: "http://ad.test/".into(),
            method: "GET".into(),
            status: None,
            headers: vec![],
            body: vec![],
        };
        let mock = plan.apply_request(&mut message).unwrap().unwrap();
        let types: Vec<_> = mock
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(types, ["application/json"]);
        assert_eq!(mock.body, b"{}");
        assert_eq!(mock.header("Content-Length"), Some("2"));
    }

    #[test]
    fn reject_drop_aborts_and_background_script_allows_longer_timeout() {
        let text = "\
[Rule]
URL-REGEX,^http://drop\\.test/,REJECT-DROP
[Script]
cron \"0 8 * * *\" script-path=a.js, timeout=200, tag=daily
http-request ^http://a\\.test/ script-path=a.js, timeout=200, tag=req
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Loon)).unwrap();
        let mut resources = Resources::new();
        resources.insert("a.js".into(), Arc::<[u8]>::from(&b"$done({});"[..]));
        let plan = compile_module(&ir, &BTreeMap::new(), &resources).unwrap();
        assert_eq!(plan.scripts.len(), 2, "{:?}", plan.warnings);
        assert_eq!(plan.scripts[0].timeout, 200);
        assert_eq!(plan.scripts[1].timeout, 60);
        let mut msg = Message {
            url: "http://drop.test/x".into(),
            method: "GET".into(),
            status: None,
            headers: vec![],
            body: vec![],
        };
        let err = plan.apply_request(&mut msg).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    fn reject_underscore_and_gateway_address_warning() {
        let text = "\
[Rewrite]
^https://ad\\.test/ reject_img
^https://gw\\.test/ 302 http://{{{GATEWAY_ADDRESS}}}/ok
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Loon)).unwrap();
        let plan = compile_module(&ir, &BTreeMap::new(), &Resources::new()).unwrap();
        assert_eq!(plan.request.len(), 2, "{:?}", plan.warnings);
        assert!(matches!(&plan.request[0].actions[0], Action::Reject(200, k) if k == "img"));
        assert!(plan.warnings.iter().any(|w| w.contains("{{{GATEWAY_ADDRESS}}}")), "{:?}", plan.warnings);
    }

    #[test]
    fn map_local_base64_header_and_extended_status_code() {
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            "Content-Type: application/json\r\nX-Test: ok",
        );
        let text = format!(
            "[Map Local]\n^http://a\\.test/ data-type=text data=\"{{}}\" header=\"{encoded}\" status-code=700\n^http://b\\.test/ data-type=text data=\"{{}}\" status-code=1000\n"
        );
        let ir = oryn_module::parse(&text, Some(ModuleFormat::Surge)).unwrap();
        let plan = compile_module(&ir, &BTreeMap::new(), &Resources::new()).unwrap();
        assert_eq!(plan.request.len(), 1, "{:?}", plan.warnings);
        let Action::Mock { status, headers, .. } = &plan.request[0].actions[0] else {
            panic!("expected mock");
        };
        assert_eq!(*status, Some(700));
        assert_eq!(
            headers,
            &[
                ("Content-Type".into(), "application/json".into()),
                ("X-Test".into(), "ok".into()),
            ]
        );
        assert!(plan.warnings.iter().any(|w| w.contains("invalid Map Local HTTP status")), "{:?}", plan.warnings);
    }

    #[test]
    fn event_script_triggers_and_unsupported_kinds() {
        let text = "\
[Script]
engine-started script-path=a.js, tag=on_start
profile-reloaded script-path=a.js, tag=on_reload
notif = type=event, event-name=notification, script-path=a.js
dns_s = type=dns, domain=a.test, script-path=a.js
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Loon)).unwrap();
        let mut resources = Resources::new();
        resources.insert("a.js".into(), Arc::<[u8]>::from(&b"$done({});"[..]));
        let plan = compile_module(&ir, &BTreeMap::new(), &resources).unwrap();
        assert_eq!(plan.scripts.len(), 3, "{:?}", plan.warnings);
        assert_eq!(plan.scripts[0].event.as_deref(), Some("engine-started"));
        assert_eq!(plan.scripts[1].event.as_deref(), Some("profile-reloaded"));
        assert_eq!(plan.scripts[2].event.as_deref(), Some("notification"));
        assert!(plan.warnings.iter().any(|w| w.contains("notification") && w.contains("no runtime trigger")), "{:?}", plan.warnings);
        assert!(plan.warnings.iter().any(|w| w.contains("script kind dns is not supported")), "{:?}", plan.warnings);
    }

    #[test]
    fn unknown_and_wake_system_script_options_warn_instead_of_dropping() {
        let text = "\
[Script]
s1 = type=http-request, pattern=^https://a\\.test/, script-path=a.js, script-update-interval=86400, wake-system=true, future-flag=1
s2 = type=http-request, pattern=^https://b\\.test/, script-path=a.js, timeout=bad
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Surge)).unwrap();
        let mut resources = Resources::new();
        resources.insert("a.js".into(), Arc::<[u8]>::from(&b"$done({});"[..]));
        let plan = compile_module(&ir, &BTreeMap::new(), &resources).unwrap();
        assert_eq!(plan.scripts.len(), 1, "{:?}", plan.warnings);
        assert_eq!(plan.scripts[0].name, "s1");
        assert!(plan.warnings.iter().any(|w| w.contains("future-flag")), "{:?}", plan.warnings);
        assert!(plan.warnings.iter().any(|w| w.contains("wake-system")), "{:?}", plan.warnings);
        assert!(plan.warnings.iter().any(|w| w.contains("script skipped")), "{:?}", plan.warnings);
    }

    #[test]
    fn resource_limits_notice_and_max_size_clamping() {
        let text = "\
[Script]
normal = type=http-response, pattern=^https://ok\\.test/, script-path=a.js, timeout=20, requires-body=true
unbounded = type=http-response, pattern=^https://a\\.test/, script-path=a.js, max-size=-1
oversize = type=http-response, pattern=^https://b\\.test/, script-path=a.js, max-size=10485760, timeout=120
cronjob = type=cron, cronexp=\"0 * * * *\", script-path=a.js
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Surge)).unwrap();
        let mut resources = Resources::new();
        resources.insert("a.js".into(), Arc::<[u8]>::from(&b"$done({});"[..]));
        let plan = compile_module(&ir, &BTreeMap::new(), &resources).unwrap();
        assert_eq!(plan.scripts.len(), 4, "{:?}", plan.warnings);
        assert_eq!(plan.scripts[0].timeout, 20);
        assert_eq!(plan.scripts[1].timeout, DEFAULT_SCRIPT_TIMEOUT);
        assert_eq!(plan.scripts[1].max_size, MAX_BODY);
        assert_eq!(plan.scripts[2].max_size, MAX_BODY);
        assert_eq!(plan.scripts[2].timeout, DEFAULT_HTTP_SCRIPT_MAX_TIMEOUT);
        assert!(
            plan.warnings.iter().all(|w| !w.contains("script normal:") && !w.contains("script cronjob:")),
            "normal scripts within limits must not emit false warnings: {:?}",
            plan.warnings
        );
        assert!(plan.warnings.iter().any(|w| w.contains("script max-size -1 capped to Oryn limit: 4194304 bytes")), "{:?}", plan.warnings);
        assert!(plan.warnings.iter().any(|w| w.contains("script max-size 10485760 capped to Oryn limit: 4194304 bytes")), "{:?}", plan.warnings);
        assert!(plan.warnings.iter().any(|w| w.contains("script timeout 120s rounded up and capped to Oryn limit: 60s (maximum 60s)")), "{:?}", plan.warnings);

        let desktop = InspectLimits {
            max_body: DESKTOP_MAX_BODY,
            ..Default::default()
        };
        let dplan = compile_module_with_limits(&ir, &BTreeMap::new(), &resources, &[], desktop).unwrap();
        assert_eq!(dplan.max_body, DESKTOP_MAX_BODY);
        assert_eq!(dplan.scripts[1].max_size, DESKTOP_MAX_BODY);
        assert_eq!(dplan.scripts[2].max_size, DESKTOP_MAX_BODY);
        assert!(dplan.warnings.iter().any(|w| w.contains("script max-size 10485760 capped to Oryn limit: 8388608 bytes")), "{:?}", dplan.warnings);
    }

    #[test]
    fn loon_json_replace_parses_object_and_array_literals() {
        let text = "\
[Rewrite]
response if ${url} ~= /^https:\\/\\/api\\.example\\/feed$/i then response.json.replace([\"data.items\", \"data.meta\", \"data.label\", \"data.flag\"], [\"[]\", \"{}\", \"plain\", 0])
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Loon)).unwrap();
        let plan = compile_module(&ir, &BTreeMap::new(), &Resources::new()).unwrap();
        let req = Message {
            url: "https://api.example/feed".into(),
            method: "GET".into(),
            status: None,
            headers: vec![],
            body: vec![],
        };
        let mut resp = Message {
            url: req.url.clone(),
            method: "GET".into(),
            status: Some(200),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: br#"{"data":{"items":[1,2],"meta":{"ad":true},"label":"old","flag":1}}"#.to_vec(),
        };
        plan.apply_response(&mut resp, &req).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"data":{"items":[],"meta":{},"label":"plain","flag":0}})
        );
    }

    #[test]
    fn decode_body_cow_borrows_identity_and_respects_custom_limit() {
        let mut msg = Message {
            url: "https://a.test/".into(),
            method: "GET".into(),
            status: Some(200),
            headers: vec![],
            body: vec![b'x'; 2 * 1024 * 1024],
        };
        let cow = crate::decode_body_cow(&msg, MAX_BODY).unwrap();
        assert!(matches!(cow, crate::Cow::Borrowed(_)));
        assert_eq!(cow.len(), 2 * 1024 * 1024);
        assert!(crate::decode_body_cow(&msg, 1024 * 1024).is_err());

        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut enc, &vec![b'y'; 2 * 1024 * 1024]).unwrap();
        msg.body = enc.finish().unwrap();
        msg.set_header("Content-Encoding", "gzip".into());
        let cow = crate::decode_body_cow(&msg, MAX_BODY).unwrap();
        assert!(matches!(cow, crate::Cow::Owned(_)));
        assert_eq!(cow.len(), 2 * 1024 * 1024);
    }

    #[test]
    fn loon_dsl_null_reject_variants_and_jq_path_work() {
        let text = "\
[Argument]
opt = input, tag=Optional
[Rewrite]
request if ${url} ~= /^https:\\/\\/ad\\.test\\/bare$/ then reject
request if ${url} ~= /^https:\\/\\/ad\\.test\\/video$/ then reject_video(200)
response if ${url} ~= /^https:\\/\\/ad\\.test\\/resp-reject$/ then reject_dict(200)
response if ${url} ~= /^https:\\/\\/api\\.test\\/null$/ && ${response.header['Content-Encoding']} == null then response.json.replace([\"a\", \"b\"], [false, null])
response if ${url} ~= /^https:\\/\\/api\\.test\\/jqfile$/ then response.json.jq(\"jq-path=filter.jq\")
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Loon)).unwrap();
        let mut resources = Resources::new();
        resources.insert("filter.jq".into(), Arc::<[u8]>::from(&b"del(.ad)"[..]));
        let plan = compile_module(&ir, &BTreeMap::new(), &resources).unwrap();
        assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
        assert_eq!(plan.request.len(), 2);
        assert_eq!(plan.response.len(), 3);

        // 0 参 reject -> 404；reject_video(200) -> 200 video/mp4
        let mut req1 = Message { url: "https://ad.test/bare".into(), method: "GET".into(), status: None, headers: vec![], body: vec![] };
        let r1 = plan.apply_request(&mut req1).unwrap().unwrap();
        assert_eq!(r1.status, Some(404));

        let mut req2 = Message { url: "https://ad.test/video".into(), method: "GET".into(), status: None, headers: vec![], body: vec![] };
        let r2 = plan.apply_request(&mut req2).unwrap().unwrap();
        assert_eq!(r2.status, Some(200));
        assert_eq!(r2.header("Content-Type"), Some("video/mp4"));

        // response 阶段 reject_dict(200) 直接替换响应为 {}
        let req3 = Message { url: "https://ad.test/resp-reject".into(), method: "GET".into(), status: None, headers: vec![], body: vec![] };
        let mut resp3 = Message { url: req3.url.clone(), method: "GET".into(), status: Some(200), headers: vec![], body: b"{\"ad\":1}".to_vec() };
        plan.apply_response(&mut resp3, &req3).unwrap();
        assert_eq!(resp3.body, b"{}");
        assert_eq!(resp3.header("Content-Type"), Some("application/json"));

        // 显式 null 字面量在 header 判空和 json.replace 中均可用
        let req4 = Message { url: "https://api.test/null".into(), method: "GET".into(), status: None, headers: vec![], body: vec![] };
        let mut resp4 = Message { url: req4.url.clone(), method: "GET".into(), status: Some(200), headers: vec![], body: br#"{"a":true,"b":1}"#.to_vec() };
        plan.apply_response(&mut resp4, &req4).unwrap();
        let v4: Value = serde_json::from_slice(&resp4.body).unwrap();
        assert_eq!(v4, serde_json::json!({"a": false, "b": null}));

        // response.json.jq("jq-path=...")
        let req5 = Message { url: "https://api.test/jqfile".into(), method: "GET".into(), status: None, headers: vec![], body: vec![] };
        let mut resp5 = Message { url: req5.url.clone(), method: "GET".into(), status: Some(200), headers: vec![], body: br#"{"ad":1,"ok":2}"#.to_vec() };
        plan.apply_response(&mut resp5, &req5).unwrap();
        let v5: Value = serde_json::from_slice(&resp5.body).unwrap();
        assert_eq!(v5, serde_json::json!({"ok": 2}));

        // 缺失插件参数在非参数对象中仍然报错，不因显式 null 放行而失效
        let bad = "[Argument]\nopt = input, tag=Optional\n[Rewrite]\nrequest if ${url} == ${opt} then reject\n";
        let bad_ir = oryn_module::parse(bad, Some(ModuleFormat::Loon)).unwrap();
        let bad_plan = compile_module(&bad_ir, &BTreeMap::new(), &Resources::new()).unwrap();
        assert!(bad_plan.request.is_empty());
        assert!(bad_plan.warnings.iter().any(|w| w.contains("missing plugin value")), "{:?}", bad_plan.warnings);
    }

    #[test]
    fn surge_map_local_json_quotes_body_jq_header_spaces_and_script_options() {
        let text = "\
[URL Rewrite]
^https://qx\\.test/ad url reject-tinygif
^https://s3\\.test/ad - reject-no-drop
[Header Rewrite]
^https://ua\\.test/ header-replace User-Agent Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/537.36
[Body Rewrite]
http-response-jq ^https://jq\\.test/api \"delpaths([[\"a\"], [\"b\", \"c\"]])\"
[Map Local]
^https://ml\\.test/api data-type=text data=\"{\"code\": 0, \"msg\": \"ok\"}\" header=\"Content-Type:application/json\" status-code=200
[Script]
http-response ^https://sp\\.test/ requires-body=1 script-path=a.js, binary-body=true, control-api=true, tag=S1, extra
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Surge)).unwrap();
        let mut resources = Resources::new();
        resources.insert("a.js".into(), Arc::<[u8]>::from(&b"$done({});"[..]));
        let plan = compile_module(&ir, &BTreeMap::new(), &resources).unwrap();
        assert!(plan.warnings.iter().all(|w| !w.contains("skipped")), "{:?}", plan.warnings);
        assert_eq!(plan.request.len(), 4);
        assert_eq!(plan.response.len(), 1);
        assert_eq!(plan.scripts.len(), 1);
        assert!(plan.scripts[0].requires_body);
        assert!(plan.scripts[0].binary);
        assert_eq!(plan.scripts[0].name, "S1,extra");

        // Header Rewrite 带空格 User-Agent
        let mut hreq = Message {
            url: "https://ua.test/".into(),
            method: "GET".into(),
            status: None,
            headers: vec![("User-Agent".into(), "Old".into())],
            body: vec![],
        };
        plan.apply_request(&mut hreq).unwrap();
        assert_eq!(hreq.header("User-Agent"), Some("Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/537.36"));

        // Map Local 未转义内层 JSON 引号
        let mut mreq = Message { url: "https://ml.test/api".into(), method: "GET".into(), status: None, headers: vec![], body: vec![] };
        let mresp = plan.apply_request(&mut mreq).unwrap().unwrap();
        assert_eq!(mresp.status, Some(200));
        assert_eq!(std::str::from_utf8(&mresp.body).unwrap(), r#"{"code": 0, "msg": "ok"}"#);

        // Body Rewrite 双引号 jq 含空格与 JSON 路径
        let jreq = Message { url: "https://jq.test/api".into(), method: "GET".into(), status: None, headers: vec![], body: vec![] };
        let mut jresp = Message { url: jreq.url.clone(), method: "GET".into(), status: Some(200), headers: vec![], body: br#"{"a":1,"b":{"c":2,"d":3}}"#.to_vec() };
        plan.apply_response(&mut jresp, &jreq).unwrap();
        let jv: Value = serde_json::from_slice(&jresp.body).unwrap();
        assert_eq!(jv, serde_json::json!({"b": {"d": 3}}));
    }

    #[test]
    fn compiles_egern_esm_script_with_env_schema_and_script_env() {
        let yaml = r#"
name: Egern Native Env
env_schema:
  CLIENT:
    name: Client
    default_value: Telegram
  MODE:
    name: Mode
    default_value: default_mode
scriptings:
  - http_request:
      name: Redirect
      match: '^https://t\.me/'
      script_url: https://example.test/native.js
      env:
        MODE: script_override
"#;
        let ir = oryn_module::parse_named(yaml, Some(ModuleFormat::Egern), "native.yaml").unwrap();
        let mut resources = Resources::new();
        resources.insert(
            "https://example.test/native.js".into(),
            Arc::<[u8]>::from(&b"export default async function(ctx) { return { url: ctx.env.CLIENT }; }"[..]),
        );
        let overrides = BTreeMap::from([("CLIENT".into(), "Swiftgram".into())]);
        let plan = compile_module(&ir, &overrides, &resources).unwrap();
        assert!(plan.warnings.is_empty(), "{:?}", plan.warnings);
        assert_eq!(plan.scripts.len(), 1);
        assert_eq!(plan.scripts[0].env.get("CLIENT").map(String::as_str), Some("Swiftgram"));
        assert_eq!(plan.scripts[0].env.get("MODE").map(String::as_str), Some("script_override"));
        assert_eq!(plan.scripts[0].name, "Redirect");
    }

    #[test]
    fn compile_edge_case_regressions() {
        // 1. 未锚定 http- 前缀 URL 正则不被误判为 stage；Map Local JSON 内含 `}`；
        //    body-json-replace 单引号去引号；Surge unquoted argument=k1=v1,k2=v2；
        //    Loon DSL `${request.header["X-}Foo"]}` 双引号含 `}`；Egern 含 `|` 头与 `http-` 脚本名。
        let text = "\
[URL Rewrite]
http-api\\.example\\.com - reject
[Map Local]
^https://brace\\.test/ data-type=text data=\"{\"msg\":\"a } b\"}\" status-code=200
^https://b64\\.test/ data-type=base64 data=\"aGVsbG8\" status-code=200
[Rewrite]
^https://js\\.test/ response-body-json-replace msg 'hello'
[Script]
s = type=http-request, pattern=^https://arg\\.test/, script-path=a.js, argument=k1=v1,k2=v2, timeout=15
";
        let ir = oryn_module::parse(text, Some(ModuleFormat::Surge)).unwrap();
        let mut resources = Resources::new();
        resources.insert("a.js".into(), Arc::<[u8]>::from(&b"$done({});"[..]));
        let plan = compile_module(&ir, &BTreeMap::new(), &resources).unwrap();
        assert!(plan.warnings.iter().all(|w| !w.contains("skipped")), "{:?}", plan.warnings);
        assert_eq!(plan.request.len(), 3);
        let Action::Mock { body: brace_body, .. } = &plan.request[1].actions[0] else { panic!() };
        assert_eq!(brace_body, br#"{"msg":"a } b"}"#);
        let Action::Mock { body: b64_body, .. } = &plan.request[2].actions[0] else { panic!() };
        assert_eq!(b64_body, b"hello");
        assert_eq!(plan.scripts.len(), 1);
        assert_eq!(plan.scripts[0].argument, Value::String("k1=v1,k2=v2".into()));
        assert_eq!(plan.scripts[0].timeout, 15);

        let req = Message { url: "https://js.test/".into(), method: "GET".into(), status: None, headers: vec![], body: vec![] };
        let mut resp = Message { url: req.url.clone(), method: "GET".into(), status: Some(200), headers: vec![], body: br#"{"msg":"old"}"#.to_vec() };
        plan.apply_response(&mut resp, &req).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&resp.body).unwrap(), serde_json::json!({"msg": "hello"}));

        // 2. Loon DSL 双引号头名含 `}`
        let dsl = "[Rewrite]\nrequest if ${request.header[\"X-}Foo\"]} == \"ok\" then reject\n";
        let dsl_ir = oryn_module::parse(dsl, Some(ModuleFormat::Loon)).unwrap();
        let dsl_plan = compile_module(&dsl_ir, &BTreeMap::new(), &Resources::new()).unwrap();
        assert_eq!(dsl_plan.request.len(), 1, "{:?}", dsl_plan.warnings);
        let mut dreq = Message {
            url: "https://a.test/".into(),
            method: "GET".into(),
            status: None,
            headers: vec![("X-}Foo".into(), "ok".into())],
            body: vec![],
        };
        assert!(dsl_plan.apply_request(&mut dreq).unwrap().is_some());

        // 3. Egern 含 `|` 的 Map Local 头与 `http-` / `=` 脚本名
        let egern = r#"
name: Edge
map_locals:
  - match: '^https://pipe\.test/a b$'
    headers:
      X-Pipe: 'left|right'
    body: 'ok'
scriptings:
  - http_request:
      name: 'http-req=v1'
      match: '^https://pipe\.test/'
      script_url: a.js
"#;
        let eir = oryn_module::parse_named(egern, Some(ModuleFormat::Egern), "edge.yaml").unwrap();
        let eplan = compile_module(&eir, &BTreeMap::new(), &resources).unwrap();
        assert!(eplan.warnings.is_empty(), "{:?}", eplan.warnings);
        assert_eq!(eplan.scripts.len(), 1);
        assert_eq!(eplan.scripts[0].name, "http-req=v1");
        let Action::Mock { headers, .. } = &eplan.request[0].actions[0] else { panic!() };
        assert_eq!(headers, &[("X-Pipe".into(), "left|right".into())]);
    }
}
