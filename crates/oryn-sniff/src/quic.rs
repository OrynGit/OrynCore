//! QUIC Initial 包解密与 ClientHello 重组（RFC 9001 §5、RFC 9369 及 draft-29..34）。

use std::collections::BTreeMap;

use ring::aead::quic::{HeaderProtectionKey, AES_128};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hkdf;

use crate::{client_hello_sni, Sniff};

const V1: u32 = 0x0000_0001;
const V2: u32 = 0x6b33_43cf;
/// draft-29..32 共用 draft-29 盐（Tengine / 阿里云 / Cronet 等仍在广泛协商）。
const DRAFT_29: u32 = 0xff00_001d;
const DRAFT_32: u32 = 0xff00_0020;
/// draft-33..34 与 RFC 9001 v1 共用最终盐。
const DRAFT_33: u32 = 0xff00_0021;
const DRAFT_34: u32 = 0xff00_0022;

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
const SALT_DRAFT_29: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0,
    0x43, 0x90, 0xa8, 0x99,
];
/// CRYPTO 流重组的上限。
const MAX_CRYPTO: usize = 64 * 1024;

/// 返回支持的 IETF QUIC 版本对应的 `(初始盐, 标签前缀, Initial 包类型)`。
fn version_params(version: u32) -> Option<(&'static [u8; 20], &'static [u8], u8)> {
    match version {
        V1 | DRAFT_33..=DRAFT_34 => Some((&SALT_V1, b"quic ", 0)),
        V2 => Some((&SALT_V2, b"quicv2 ", 1)),
        DRAFT_29..=DRAFT_32 => Some((&SALT_DRAFT_29, b"quic ", 0)),
        _ => None,
    }
}

/// 判断 UDP 数据报是否为 QUIC 握手首包（IETF QUIC v1 / v2 / draft-29..34 或常见 gQUIC）。
pub fn is_quic_initial(d: &[u8]) -> bool {
    if d.len() >= 5 && d[0] & 0xc0 == 0xc0 {
        let version = u32::from_be_bytes([d[1], d[2], d[3], d[4]]);
        if version_params(version).is_some() {
            return true;
        }
    }
    // gQUIC Q046 / Q050 / T050 / T051（IETF 风格长包头，版本为 4 字节 ASCII）
    if d.len() >= 5
        && d[0] & 0x80 == 0x80
        && matches!(&d[1..5], b"Q046" | b"Q050" | b"T050" | b"T051")
    {
        return true;
    }
    // gQUIC Q043（旧公有头：bit 0 = version flag，bit 3 = 8-byte CID，版本紧跟 8 字节 CID 后）
    d.len() >= 13 && (d[0] & 0x89) == 0x09 && &d[9..13] == b"Q043"
}

struct Keys {
    key: LessSafeKey,
    iv: [u8; 12],
    hp: HeaderProtectionKey,
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// 零堆分配 HKDF-Expand-Label：标签总长不超过 32 字节。
fn expand_label_array<const N: usize>(prk: &hkdf::Prk, prefix: &[u8], label: &[u8]) -> [u8; N] {
    let mut full = [0u8; 32];
    let tls_prefix = b"tls13 ";
    let full_len = tls_prefix.len() + prefix.len() + label.len();
    full[..tls_prefix.len()].copy_from_slice(tls_prefix);
    full[tls_prefix.len()..tls_prefix.len() + prefix.len()].copy_from_slice(prefix);
    full[tls_prefix.len() + prefix.len()..full_len].copy_from_slice(label);
    let len_bytes = (N as u16).to_be_bytes();
    let label_len = [full_len as u8];
    let info: [&[u8]; 4] = [&len_bytes, &label_len, &full[..full_len], &[0u8]];
    let mut out = [0u8; N];
    prk.expand(&info, Len(N))
        .and_then(|okm| okm.fill(&mut out))
        .expect("HKDF 长度合法");
    out
}

fn initial_keys(version: u32, dcid: &[u8]) -> Option<Keys> {
    let (salt, prefix, _) = version_params(version)?;
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(dcid);
    let client = expand_label_array::<32>(&initial, b"", b"client in");
    let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client);
    let key = expand_label_array::<16>(&client, prefix, b"key");
    let iv = expand_label_array::<12>(&client, prefix, b"iv");
    let hp = expand_label_array::<16>(&client, prefix, b"hp");
    Some(Keys {
        key: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?),
        iv,
        hp: HeaderProtectionKey::new(&AES_128, &hp).ok()?,
    })
}

fn varint(b: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *b.get(*pos)?;
    let len = 1usize << (first >> 6);
    let end = pos.checked_add(len)?;
    let bytes = b.get(*pos..end)?;
    let mut v = (first & 0x3f) as u64;
    for &x in &bytes[1..] {
        v = (v << 8) | x as u64;
    }
    *pos = end;
    Some(v)
}

/// 逐个输入客户端发出的 UDP 数据报，直到解析出 SNI。
#[derive(Default)]
pub struct QuicSniffer {
    crypto: BTreeMap<u64, Vec<u8>>,
    total: usize,
    /// 第一个成功解密的 Initial 包的版本、DCID 与派生密钥，多包握手复用。
    session: Option<(u32, Vec<u8>, Keys)>,
}

impl QuicSniffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, datagram: &[u8]) -> Sniff {
        match self.process(datagram) {
            None => Sniff::NotMatch,
            Some(()) => self.try_parse(),
        }
    }

    /// 解析数据报中的所有 Initial 包；`None` 表示不是 QUIC Initial。
    fn process(&mut self, d: &[u8]) -> Option<()> {
        let mut offset = 0;
        let mut any = false;
        while offset < d.len() {
            let pkt = &d[offset..];
            let Some(&b0) = pkt.first() else { break };
            if b0 & 0x80 == 0 {
                break; // 短包头
            }
            let Some(ver_bytes) = pkt.get(1..5) else {
                break;
            };
            let version = u32::from_be_bytes(ver_bytes.try_into().unwrap());
            let Some((_, _, initial_ty)) = version_params(version) else {
                break;
            };
            let ty = (b0 >> 4) & 0x03;
            let is_initial = ty == initial_ty;
            let mut pos = 5;
            let Some(&dcid_len) = pkt.get(pos) else { break };
            let dcid_len = dcid_len as usize;
            if dcid_len > 20 {
                break;
            }
            let Some(dcid_end) = pos.checked_add(1 + dcid_len) else {
                break;
            };
            let Some(dcid) = pkt.get(pos + 1..dcid_end) else {
                break;
            };
            pos = dcid_end;
            let Some(&scid_len) = pkt.get(pos) else { break };
            let Some(next_pos) = pos.checked_add(1 + scid_len as usize) else {
                break;
            };
            pos = next_pos;
            if is_initial {
                let Some(token) = varint(pkt, &mut pos).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(next_pos) = pos.checked_add(token) else {
                    break;
                };
                pos = next_pos;
            }
            let Some(length) = varint(pkt, &mut pos).and_then(|v| usize::try_from(v).ok()) else {
                break;
            };
            let Some(end) = pos.checked_add(length) else {
                break;
            };
            if end > pkt.len() {
                break;
            }
            if is_initial {
                let plain = match &self.session {
                    Some((v, id, keys)) if *v == version && id.as_slice() == dcid => {
                        decrypt(&pkt[..end], pos, keys)
                    }
                    Some(_) => None,
                    None => {
                        let Some(keys) = initial_keys(version, dcid) else {
                            break;
                        };
                        match decrypt(&pkt[..end], pos, &keys) {
                            Some(plain) => {
                                // 仅在解密与认证通过后记录会话，避免伪包或损坏包污染 DCID
                                self.session = Some((version, dcid.to_vec(), keys));
                                Some(plain)
                            }
                            None => None,
                        }
                    }
                };
                if let Some(plain) = plain {
                    if self.frames(&plain).is_some() {
                        any = true;
                    } else if !any {
                        return None;
                    }
                }
            }
            offset += end;
        }
        any.then_some(())
    }

    fn frames(&mut self, p: &[u8]) -> Option<()> {
        let mut pos = 0;
        while pos < p.len() {
            let ty = varint(p, &mut pos)?;
            match ty {
                0x00 | 0x01 => {} // PADDING / PING
                0x02 | 0x03 => {
                    varint(p, &mut pos)?;
                    varint(p, &mut pos)?;
                    let ranges = varint(p, &mut pos)?;
                    varint(p, &mut pos)?;
                    for _ in 0..ranges {
                        varint(p, &mut pos)?;
                        varint(p, &mut pos)?;
                    }
                    if ty == 0x03 {
                        for _ in 0..3 {
                            varint(p, &mut pos)?;
                        }
                    }
                }
                0x06 => {
                    let off = varint(p, &mut pos)?;
                    let len = usize::try_from(varint(p, &mut pos)?).ok()?;
                    let end = pos.checked_add(len)?;
                    let data = p.get(pos..end)?;
                    pos = end;
                    match self.crypto.entry(off) {
                        std::collections::btree_map::Entry::Occupied(mut e) => {
                            // 保留同偏移更长的片段，并只按净增字节计入 total，防止重传误触上限
                            if data.len() > e.get().len() {
                                let diff = data.len() - e.get().len();
                                if self.total.checked_add(diff).is_none_or(|t| t > MAX_CRYPTO) {
                                    return None;
                                }
                                self.total += diff;
                                *e.get_mut() = data.to_vec();
                            }
                        }
                        std::collections::btree_map::Entry::Vacant(e) => {
                            if self.total.checked_add(len).is_none_or(|t| t > MAX_CRYPTO) {
                                return None;
                            }
                            self.total += len;
                            e.insert(data.to_vec());
                        }
                    }
                }
                0x1c | 0x1d => return Some(()), // CONNECTION_CLOSE
                _ => return Some(()),           // Initial 中不应出现的帧：停止解析该包
            }
        }
        Some(())
    }

    fn try_parse(&self) -> Sniff {
        // 从偏移 0 开始拼出连续的数据
        let mut stream: Vec<u8> = Vec::new();
        for (&off, data) in &self.crypto {
            let Ok(off) = usize::try_from(off) else {
                break;
            };
            if off > stream.len() {
                break;
            }
            let Some(end) = off.checked_add(data.len()) else {
                break;
            };
            if end > stream.len() {
                stream.extend_from_slice(&data[stream.len() - off..]);
            }
        }
        if stream.is_empty() {
            return Sniff::NeedMore;
        }
        client_hello_sni(&stream)
    }
}

/// 去除包头保护并解密，返回明文负载。`pn_offset` 为包号的起始位置。
fn decrypt(pkt: &[u8], pn_offset: usize, keys: &Keys) -> Option<Vec<u8>> {
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = pn_offset.checked_add(20)?;
    let sample = pkt.get(sample_start..sample_end)?;
    let mask = keys.hp.new_mask(sample).ok()?;
    let mut stack_hdr = [0u8; 128];
    let mut heap_hdr = Vec::new();
    let hdr_slice = pkt.get(..sample_start)?;
    let header: &mut [u8] = if hdr_slice.len() <= stack_hdr.len() {
        stack_hdr[..hdr_slice.len()].copy_from_slice(hdr_slice);
        &mut stack_hdr[..hdr_slice.len()]
    } else {
        heap_hdr.extend_from_slice(hdr_slice);
        &mut heap_hdr
    };
    header[0] ^= mask[0] & 0x0f;
    let pn_len = (header[0] & 0x03) as usize + 1;
    let header = &mut header[..pn_offset + pn_len];
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | header[pn_offset + i] as u64;
    }
    let mut nonce = keys.iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let mut payload = pkt.get(pn_offset + pn_len..)?.to_vec();
    let plain_len = keys
        .key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&*header),
            &mut payload,
        )
        .ok()?
        .len();
    payload.truncate(plain_len);
    Some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::client_hello;

    fn put_varint(out: &mut Vec<u8>, v: u64) {
        if v < 64 {
            out.push(v as u8);
        } else if v < 16384 {
            out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        } else {
            out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
        }
    }

    /// 测试用：按 RFC 9001 构造并加密一个客户端 Initial 包。
    fn seal_initial(version: u32, dcid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
        let keys = initial_keys(version, dcid).unwrap();
        let ty: u8 = if version == V2 { 1 } else { 0 };
        let mut payload = frames.to_vec();
        payload.resize(payload.len().max(1162), 0); // PADDING，客户端 Initial 至少 1200 字节
        let pn_len = 4usize;
        let mut header = vec![0xc0 | (ty << 4) | (pn_len as u8 - 1)];
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // SCID 长度
        put_varint(&mut header, 0); // token
        put_varint(&mut header, (pn_len + payload.len() + 16) as u64);
        let pn_offset = header.len();
        header.extend_from_slice(&pn.to_be_bytes());
        let mut nonce = keys.iv;
        for (i, b) in (pn as u64).to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        keys.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header),
                &mut payload,
            )
            .unwrap();
        let mut pkt = header;
        pkt.extend_from_slice(&payload);
        let mask = keys
            .hp
            .new_mask(&pkt[pn_offset + 4..pn_offset + 20])
            .unwrap();
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            pkt[pn_offset + i] ^= mask[1 + i];
        }
        pkt
    }

    fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
        let mut f = vec![0x06];
        put_varint(&mut f, offset as u64);
        put_varint(&mut f, data.len() as u64);
        f.extend_from_slice(data);
        f
    }

    fn handshake_bytes(sni: &str) -> Vec<u8> {
        client_hello(sni)[5..].to_vec() // 去掉 TLS 记录头
    }

    #[test]
    fn rfc9001_client_initial_keys() {
        // RFC 9001 附录 A.1 的测试向量
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, &SALT_V1).extract(&dcid);
        let client = hkdf::Prk::new_less_safe(
            hkdf::HKDF_SHA256,
            &expand_label_array::<32>(&initial, b"", b"client in"),
        );
        assert_eq!(
            expand_label_array::<16>(&client, b"quic ", b"key").as_slice(),
            hex("1f369613dd76d5467730efcbe3b1a22d").as_slice()
        );
        assert_eq!(
            expand_label_array::<12>(&client, b"quic ", b"iv").as_slice(),
            hex("fa044b2f42a3fd3b46fb255c").as_slice()
        );
        assert_eq!(
            expand_label_array::<16>(&client, b"quic ", b"hp").as_slice(),
            hex("9f50449e04a0e810283a1e9933adedd2").as_slice()
        );
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn single_packet_v1_v2_and_drafts() {
        for version in [V1, V2, DRAFT_29, 0xff00_001e, 0xff00_001f, DRAFT_32, DRAFT_33, DRAFT_34] {
            let hs = handshake_bytes("quic.example");
            let pkt = seal_initial(version, &[1, 2, 3, 4, 5, 6, 7, 8], 0, &crypto_frame(0, &hs));
            assert!(is_quic_initial(&pkt), "version {version:x}");
            let mut s = QuicSniffer::new();
            assert_eq!(
                s.push(&pkt),
                Sniff::Found("quic.example".into()),
                "version {version:x}"
            );
        }
    }

    #[test]
    fn is_quic_initial_detects_ietf_and_gquic() {
        // gQUIC Q046 / Q050 / T051
        for tag in [b"Q046", b"Q050", b"T050", b"T051"] {
            let mut pkt = vec![0xc0];
            pkt.extend_from_slice(tag);
            pkt.extend_from_slice(&[0; 16]);
            assert!(is_quic_initial(&pkt), "tag {tag:?}");
        }
        // gQUIC Q043
        let mut q43 = vec![0x09, 1, 2, 3, 4, 5, 6, 7, 8];
        q43.extend_from_slice(b"Q043");
        assert!(is_quic_initial(&q43));
        // 普通 DNS / STUN / 随机负载不误判
        assert!(!is_quic_initial(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"));
        assert!(!is_quic_initial(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x08]));
    }

    #[test]
    fn split_across_packets_out_of_order() {
        let hs = handshake_bytes("split.example");
        let (a, b) = hs.split_at(hs.len() / 2);
        let dcid = [9u8; 8];
        // 第一个包：后半段在前、PING 与 PADDING 交错；第二个包：前半段
        let mut f1 = crypto_frame(a.len(), b);
        f1.push(0x01);
        f1.push(0x00);
        let p1 = seal_initial(V1, &dcid, 0, &f1);
        let p2 = seal_initial(V1, &dcid, 1, &crypto_frame(0, a));
        let mut s = QuicSniffer::new();
        assert_eq!(s.push(&p1), Sniff::NeedMore);
        assert_eq!(s.push(&p2), Sniff::Found("split.example".into()));
    }

    #[test]
    fn rejects_non_quic() {
        let mut s = QuicSniffer::new();
        assert_eq!(s.push(b"\x16\x03\x01 not quic"), Sniff::NotMatch);
        assert_eq!(s.push(&[0x40, 1, 2, 3]), Sniff::NotMatch, "短包头");
        let mut pkt = seal_initial(
            V1,
            &[1; 8],
            0,
            &crypto_frame(0, &handshake_bytes("a.example")),
        );
        let last = pkt.len() - 1;
        pkt[last] ^= 0xff; // 破坏认证标签
        assert_eq!(QuicSniffer::new().push(&pkt), Sniff::NotMatch);
    }

    /// 用真实的 QUIC 客户端（quinn）产生 Initial 包。
    #[tokio::test]
    async fn real_quinn_initial() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(oryn_tls::quic_client_config(&[b"h3"], true).unwrap());
        let connecting = endpoint.connect(addr, "real.quic.example").unwrap();
        let handle = tokio::spawn(async move {
            let _ = connecting.await;
        });
        let mut buf = vec![0u8; 2048];
        let mut s = QuicSniffer::new();
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            for _ in 0..8 {
                let (n, _) = server.recv_from(&mut buf).await.unwrap();
                match s.push(&buf[..n]) {
                    Sniff::NeedMore => continue,
                    result => return result,
                }
            }
            Sniff::NeedMore
        })
        .await;
        handle.abort();
        let _ = handle.await;
        assert_eq!(result.unwrap(), Sniff::Found("real.quic.example".into()));
    }
}
