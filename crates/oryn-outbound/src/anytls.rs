//! AnyTLS 认证与 TLS 下层；会话帧调度使用有界复用池。
use crate::{unsupported, with_timeout, wrap_tls, BoxStream, Dialer, Outbound, PacketConn};
use async_trait::async_trait;
use oryn_config::{AnyTlsSpec, TargetAddr};
use std::{io, sync::Arc};
use tokio::io::AsyncWriteExt;
pub(crate) struct AnyCarrier {
    tag: String,
    spec: AnyTlsSpec,
    auth: [u8; 64],
    dialer: Arc<dyn Dialer>,
}
impl AnyCarrier {
    pub(crate) fn new(tag: String, spec: AnyTlsSpec, dialer: Arc<dyn Dialer>) -> Self {
        let mut auth = [0u8; 64];
        auth[..32].copy_from_slice(
            ring::digest::digest(&ring::digest::SHA256, spec.password.as_bytes()).as_ref(),
        );
        auth[32..34].copy_from_slice(&30u16.to_be_bytes());
        Self {
            tag,
            spec,
            auth,
            dialer,
        }
    }
}
#[async_trait]
impl Outbound for AnyCarrier {
    fn tag(&self) -> &str {
        &self.tag
    }
    fn kind(&self) -> &'static str {
        "anytls"
    }
    async fn connect_tcp(&self, _: &TargetAddr) -> io::Result<BoxStream> {
        with_timeout(
            async {
                let s = self.dialer.dial_tcp(&self.spec.server).await?;
                let mut s = wrap_tls(s, &Some(self.spec.tls.clone()), &self.spec.server).await?;
                s.write_all(&self.auth).await?;
                s.flush().await?;
                Ok(s)
            },
            "AnyTLS authentication",
        )
        .await
    }
    async fn bind_udp(&self, _: &TargetAddr) -> io::Result<Box<dyn PacketConn>> {
        // UDP 由 MuxOutbound 在会话的 UoT 流上承载，不直接使用载体
        Err(unsupported("AnyTLS carrier does not carry UDP directly"))
    }
}
