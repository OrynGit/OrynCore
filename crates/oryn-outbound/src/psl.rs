//! 紧凑数据驱动的公共后缀列表（Public Suffix List）可注册域名提取。
//!
//! 数据来源：`psl` v2.1.245（MIT / Apache-2.0，源数据为 Mozilla Public Suffix List，MPL-2.0），
//! 仅保留多标签后缀、通配符父后缀与例外规则（单标签 TLD 与 PSL 默认 `*` 规则等价），
//! 去除原 `psl` crate 生成的 11,625 个匹配函数（约 867 KiB `.text`），改为只读 `.const` 原位二分查找，
//! 运行期零堆分配、零初始化开销。完整来源登记见 `Oryn_dev/docs/oryncore/provenance.md`。

const EXACT: &[u8] = include_bytes!("psl_data/exact.txt");
const WILD: &[u8] = include_bytes!("psl_data/wild.txt");
const EXC: &[u8] = include_bytes!("psl_data/exc.txt");

/// 在以 `\n` 分隔且按 UTF-8 字节序严格升序排列的只读静态字节表上原位二分查找。
fn table_contains(table: &[u8], needle: &[u8]) -> bool {
    if table.is_empty() || needle.is_empty() {
        return false;
    }
    let mut lo = 0usize;
    let mut hi = table.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let line_start = table[lo..mid]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(lo, |p| lo + p + 1);
        let line_end = table[line_start..hi]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(hi, |p| line_start + p);
        match table[line_start..line_end].cmp(needle) {
            std::cmp::Ordering::Equal => return true,
            std::cmp::Ordering::Less => {
                let next = (line_end + 1).min(hi);
                if next <= lo {
                    return false;
                }
                lo = next;
            }
            std::cmp::Ordering::Greater => {
                if line_start <= lo {
                    return false;
                }
                hi = line_start;
            }
        }
    }
    false
}

/// 按 Mozilla PSL 规则提取可注册域名（`eTLD+1`）。
/// 调用方应传入规范化后的小写域名；无效域名、单标签或本身即为公共后缀时返回 `None`。
pub(crate) fn domain_str(host: &str) -> Option<&str> {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return None;
    }
    // 域名按 RFC 1035 最多 127 个标签；栈上收集各标签起始偏移，热路径零堆分配。
    let mut starts = [0usize; 128];
    let mut count = 1usize;
    for (idx, b) in host.bytes().enumerate() {
        if b == b'.' {
            if count >= starts.len() {
                return None;
            }
            starts[count] = idx + 1;
            count += 1;
        }
    }
    if count < 2 {
        return None;
    }
    let bytes = host.as_bytes();
    // 1. 例外规则（`!rule`）优先级最高：命中即直接以该规则本身作为可注册域名。
    for &start in &starts[..count - 1] {
        if table_contains(EXC, &bytes[start..]) {
            return Some(&host[start..]);
        }
    }
    // 2. 从最长后缀起匹配多标签精确规则或通配符规则（`*.parent`）。
    for i in 0..count - 1 {
        let suf = &bytes[starts[i]..];
        let parent = &bytes[starts[i + 1]..];
        if table_contains(EXACT, suf) || table_contains(WILD, parent) {
            return if i == 0 {
                None
            } else {
                Some(&host[starts[i - 1]..])
            };
        }
    }
    // 3. 默认 `*` 规则：单标签 TLD，取最后两段。
    Some(&host[starts[count - 2]..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_search_hits_every_entry_and_misses_absent_keys() {
        for table in [EXACT, WILD, EXC] {
            for line in table.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                assert!(
                    table_contains(table, line),
                    "missing entry {:?}",
                    std::str::from_utf8(line)
                );
            }
            assert!(!table_contains(table, b""));
            assert!(!table_contains(table, b"0000-absent.invalid"));
            assert!(!table_contains(table, b"zzzz-absent.invalid"));
        }
    }

    #[test]
    fn registrable_domains_match_public_suffix_rules() {
        assert_eq!(domain_str("www.example.com"), Some("example.com"));
        assert_eq!(domain_str("example.com"), Some("example.com"));
        assert_eq!(domain_str("a.example.co.uk"), Some("example.co.uk"));
        assert_eq!(domain_str("example.co.uk"), Some("example.co.uk"));
        assert_eq!(domain_str("co.uk"), None);
        assert_eq!(domain_str("a.foo.ck"), Some("a.foo.ck"));
        assert_eq!(domain_str("foo.ck"), None);
        assert_eq!(domain_str("www.ck"), Some("www.ck"));
        assert_eq!(domain_str("a.www.ck"), Some("www.ck"));
        assert_eq!(domain_str("city.kawasaki.jp"), Some("city.kawasaki.jp"));
        assert_eq!(domain_str("a.city.kawasaki.jp"), Some("city.kawasaki.jp"));
        assert_eq!(domain_str("a.b.kawasaki.jp"), Some("a.b.kawasaki.jp"));
        assert_eq!(domain_str("b.kawasaki.jp"), None);
        assert_eq!(domain_str("a.b.github.io"), Some("b.github.io"));
        assert_eq!(domain_str("localhost"), None);
        assert_eq!(domain_str(""), None);
    }
}
