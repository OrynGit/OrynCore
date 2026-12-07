//! 代理协议的客户端编解码。只依赖 `AsyncRead + AsyncWrite`，不创建 socket。

pub mod http;
pub mod shadowsocks;
pub mod socks5;
pub mod trojan;
pub mod vless;
pub mod vless_encryption;

use std::io;

pub(crate) fn proto_err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

pub(crate) fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// 将字节编码为小写十六进制并追加到 `out`，零临时分配。
pub(crate) fn hex_encode(bytes: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
}

/// V2Ray（VMess / VLESS / Mux.Cool）通用端口前置地址编码：`[port:2][atyp(1=v4,2=domain,3=v6)][addr]`。
pub fn encode_v2ray_addr(target: &oryn_config::TargetAddr, out: &mut Vec<u8>) -> io::Result<()> {
    out.extend_from_slice(&target.port().to_be_bytes());
    match target {
        oryn_config::TargetAddr::Ip(std::net::SocketAddr::V4(a)) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
        }
        oryn_config::TargetAddr::Ip(std::net::SocketAddr::V6(a)) => {
            out.push(3);
            out.extend_from_slice(&a.ip().octets());
        }
        oryn_config::TargetAddr::Domain(host, _) => {
            if host.is_empty() || host.len() > 255 {
                return Err(proto_err("invalid V2Ray target domain length"));
            }
            out.extend_from_slice(&[2, host.len() as u8]);
            out.extend_from_slice(host.as_bytes());
        }
    }
    Ok(())
}

/// `host:port` 形式，IPv6 加方括号。
///
/// 域名来自隧道流量（应用请求的域名、嗅探到的 SNI），要拼进 HTTP 请求行与首部：
/// 只接受可见 ASCII 且拒绝 URL / 首部分隔符（`: / @ ? # \ [ ]`）与控制字符，防止首部/请求注入。
pub(crate) fn host_port(target: &oryn_config::TargetAddr) -> io::Result<String> {
    match target {
        oryn_config::TargetAddr::Ip(a) => Ok(a.to_string()),
        oryn_config::TargetAddr::Domain(d, p) => {
            if d.is_empty()
                || !d
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b':' | b'/' | b'@' | b'?' | b'#' | b'\\' | b'[' | b']'))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "target domain contains invalid characters",
                ));
            }
            Ok(format!("{d}:{p}"))
        }
    }
}

#[cfg(test)]
mod host_port_tests {
    use oryn_config::TargetAddr;

    #[test]
    fn rejects_header_injection() {
        assert_eq!(
            super::host_port(&TargetAddr::Domain("example.com".into(), 443)).unwrap(),
            "example.com:443"
        );
        for bad in ["a.com\r\nX: y", "a b", "", "例子.com", "a\0b"] {
            assert!(super::host_port(&TargetAddr::Domain(bad.into(), 1)).is_err(), "{bad:?}");
        }
    }
}

pub mod vmess;
