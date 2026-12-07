//! Android 上按连接五元组查出应用包名。其它平台没有这项信息，`PROCESS-NAME` 规则不会命中。

use std::net::SocketAddr;

use oryn_router::Network;

pub fn lookup(network: Network, source: SocketAddr, destination: SocketAddr) -> Option<String> {
    #[cfg(target_os = "android")]
    {
        native(network, source, destination)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (network, source, destination);
        None
    }
}

#[cfg(target_os = "android")]
fn native(network: Network, source: SocketAddr, destination: SocketAddr) -> Option<String> {
    use std::ffi::{CStr, CString};
    use std::io::Write;
    use std::sync::OnceLock;

    type Lookup = unsafe extern "C" fn(i32, *const i8, i32, *const i8, i32, *mut u8, usize) -> i32;
    static FUNC: OnceLock<Option<Lookup>> = OnceLock::new();
    let function = (*FUNC.get_or_init(|| {
        let name = CString::new("oryn_android_owner_package").ok()?;
        let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
        if symbol.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute::<_, Lookup>(symbol) })
        }
    }))?;
    let protocol = match network {
        Network::Tcp => 6,
        Network::Udp => 17,
    };
    let format_ip = |ip: std::net::IpAddr, buf: &mut [u8; 48]| -> Option<*const i8> {
        let mut cursor = std::io::Cursor::new(&mut buf[..47]);
        write!(cursor, "{ip}").ok()?;
        let pos = cursor.position() as usize;
        buf[pos] = 0;
        Some(buf.as_ptr() as *const i8)
    };
    let mut src_buf = [0u8; 48];
    let mut dst_buf = [0u8; 48];
    let src_ptr = format_ip(source.ip(), &mut src_buf)?;
    let dst_ptr = format_ip(destination.ip(), &mut dst_buf)?;
    let mut buffer = [0u8; 256];
    let found = unsafe {
        function(
            protocol,
            src_ptr,
            source.port() as i32,
            dst_ptr,
            destination.port() as i32,
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };
    if found != 1 {
        return None;
    }
    let text = CStr::from_bytes_until_nul(&buffer).ok()?.to_str().ok()?;
    (!text.is_empty()).then(|| text.to_string())
}
