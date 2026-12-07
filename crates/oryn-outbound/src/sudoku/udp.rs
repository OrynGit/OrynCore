// Sudoku UoT 格式参考 MetaCubeX/mihomo transport/sudoku/uot.go @ 88dcbf7f1614a67c3b36b848ee3592dfa92ada36。
// GPL-3.0；原文件未单列版权声明。读取与发送缓冲跨取消保留，避免错位。
use super::bad;
use crate::{BoxStream, FrameReader, FrameWriter, PacketConn, Resolver};
use async_trait::async_trait;
use bytes::Buf;
use oryn_config::TargetAddr;
use oryn_protocol::socks5;
use std::{io, net::SocketAddr, sync::{Arc, Mutex as StdMutex}};
use tokio::{
    io::{ReadHalf, WriteHalf},
    sync::Mutex,
};
pub struct Packet {
    read: Mutex<FrameReader<ReadHalf<BoxStream>>>,
    write: Mutex<FrameWriter<WriteHalf<BoxStream>>>,
    resolver: Arc<dyn Resolver>,
    resolved_cache: StdMutex<Option<(String, u16, SocketAddr)>>,
}
impl Packet {
    pub fn new(stream: BoxStream, resolver: Arc<dyn Resolver>) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            read: Mutex::new(FrameReader::new(r)),
            write: Mutex::new(FrameWriter::new(w)),
            resolver,
            resolved_cache: StdMutex::new(None),
        }
    }
}
#[async_trait]
impl PacketConn for Packet {
    async fn send_to(&self, data: &[u8], target: &TargetAddr) -> io::Result<()> {
        if data.len() > 8192 {
            return Err(bad("Sudoku UDP payload exceeds 8192 bytes"));
        }
        let dest = match target {
            TargetAddr::Ip(addr) => TargetAddr::Ip(*addr),
            TargetAddr::Domain(host, port) => {
                let cached = self
                    .resolved_cache
                    .lock()
                    .unwrap()
                    .as_ref()
                    .filter(|(h, p, _)| h == host && *p == *port)
                    .map(|(_, _, addr)| *addr);
                let addr = match cached {
                    Some(addr) => addr,
                    None => {
                        let addresses =
                            crate::resolve_target(self.resolver.as_ref(), target).await?;
                        let addr = addresses[0];
                        *self.resolved_cache.lock().unwrap() = Some((host.clone(), *port, addr));
                        addr
                    }
                };
                TargetAddr::Ip(addr)
            }
        };
        let mut addr = Vec::with_capacity(20);
        socks5::encode_addr(&dest, &mut addr)?;
        let mut frame = Vec::with_capacity(4 + addr.len() + data.len());
        frame.extend_from_slice(&(addr.len() as u16).to_be_bytes());
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(&addr);
        frame.extend_from_slice(data);
        self.write.lock().await.send(frame).await
    }
    async fn recv_from(&self, out: &mut [u8]) -> io::Result<(usize, TargetAddr)> {
        self.read
            .lock()
            .await
            .read_frame("Sudoku UoT stream closed", |pending| {
                if pending.len() < 4 {
                    return Ok(None);
                }
                let a = usize::from(u16::from_be_bytes([pending[0], pending[1]]));
                let n = usize::from(u16::from_be_bytes([pending[2], pending[3]]));
                if !(7..=259).contains(&a) || n > 8192 {
                    return Err(bad("invalid Sudoku UoT frame length"));
                }
                if pending.len() < 4 + a + n {
                    return Ok(None);
                }
                let (addr, used) = socks5::decode_addr(&pending[4..4 + a])
                    .ok_or_else(|| bad("invalid Sudoku UoT address"))?;
                if used != a {
                    return Err(bad("invalid Sudoku UoT address length"));
                }
                let len = crate::copy_datagram(&pending[4 + a..4 + a + n], out, "Sudoku");
                pending.advance(4 + a + n);
                Ok(Some((len, addr)))
            })
            .await
    }
}
