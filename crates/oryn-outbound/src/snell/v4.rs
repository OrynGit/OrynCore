//! Snell v4 记录层（Surge Snell v4 / v5 服务端都接受）。
//!
//! 移植自 sagernet/sing-snell snellv4/record.go，commit 20f2eaec77c328b7eb7e937fa9c894ee9c8a0057。
//! Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>
//! SPDX-License-Identifier: GPL-3.0-or-later
//!
//! 记录：[盐（仅第一条）] + 加密首部（版本 4、保留 2 字节、填充长度、载荷长度）+ 填充 + 载荷密文。
//! 只有第一条记录带初始填充（256–511 字节），填充按载荷密文的 0/1 比例生成，并与密文按偶数下标交换。
//! 每次写入的分块上限从约 1400 字节起，31 秒内连续写入时每次增加 1421，直到 0x3fff。
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::{Buf, BytesMut};
use rand::RngCore;

use super::{Aead, Frame, HEADER_CIPHER, HEADER_VERSION, SALT, SNELL_RNG, TAG};

pub(super) const MAX_PAYLOAD: usize = 0x3fff;
const FRAME_SIZE: usize = 1460;
const FIRST_RECORD_OVERHEAD: usize = 55;
const RESET_RECORD_OVERHEAD: usize = 39;
const INITIAL_PADDING_MIN: usize = 0x100;
const INITIAL_PADDING_SPAN: usize = 0x100;
const RESET_INTERVAL: u64 = 31;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn fill_random(buf: &mut [u8]) {
    SNELL_RNG.with(|rng| rng.borrow_mut().fill_bytes(buf));
}

pub(crate) struct Writer {
    aead: Aead,
    salt: [u8; SALT],
    salt_sent: bool,
    initial_padding: usize,
    payload_limit: usize,
    last_write: u64,
}

impl Writer {
    pub(crate) fn new(psk: &[u8]) -> io::Result<Self> {
        let salt = super::random_salt()?;
        let r = SNELL_RNG.with(|rng| rng.borrow_mut().next_u32()) as usize;
        Ok(Self {
            aead: Aead::new(psk, &salt)?,
            salt,
            salt_sent: false,
            initial_padding: INITIAL_PADDING_MIN + (r % INITIAL_PADDING_SPAN),
            payload_limit: 0,
            last_write: 0,
        })
    }

    fn limit_for(&self, now: u64) -> usize {
        if !self.salt_sent {
            return FRAME_SIZE - FIRST_RECORD_OVERHEAD - self.initial_padding;
        }
        if self.last_write != 0
            && now.saturating_sub(self.last_write) < RESET_INTERVAL
            && self.payload_limit > 0
        {
            return self.payload_limit;
        }
        FRAME_SIZE - RESET_RECORD_OVERHEAD
    }

    fn advance(&mut self, limit: usize, now: u64) {
        self.last_write = now;
        self.payload_limit = if limit < MAX_PAYLOAD {
            (limit + FRAME_SIZE - RESET_RECORD_OVERHEAD).min(MAX_PAYLOAD)
        } else {
            MAX_PAYLOAD
        };
    }

    fn padding_for(&self, payload_len: usize) -> usize {
        if self.salt_sent || payload_len == 0 {
            0
        } else {
            self.initial_padding
        }
    }

    pub(crate) fn stream(&mut self, mut data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let now = now_unix();
        let limit = self.limit_for(now);
        self.advance(limit, now);
        while !data.is_empty() {
            let take = data.len().min(limit);
            let padding = self.padding_for(take);
            self.record(&data[..take], padding, out)?;
            data = &data[take..];
        }
        Ok(())
    }

    /// UDP：整包一条记录；超过当前分块上限的包按 sing-snell 的行为拒绝。
    pub(super) fn packet(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let now = now_unix();
        let limit = self.limit_for(now);
        if data.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snell: payload length exceeds maximum",
            ));
        }
        self.advance(limit, now);
        let padding = self.padding_for(data.len());
        self.record(data, padding, out)
    }

    pub(super) fn zero(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let now = now_unix();
        let limit = self.limit_for(now);
        self.advance(limit, now);
        self.record(&[], 0, out)
    }

    fn record(&mut self, payload: &[u8], padding_len: usize, out: &mut Vec<u8>) -> io::Result<()> {
        let salt_len = if self.salt_sent { 0 } else { SALT };
        let body_len = if payload.is_empty() {
            0
        } else {
            padding_len + payload.len() + TAG
        };
        out.reserve(salt_len + HEADER_CIPHER + body_len);
        if !self.salt_sent {
            out.extend_from_slice(&self.salt);
            self.salt_sent = true;
        }
        let mut hdr_buf = [0u8; HEADER_CIPHER];
        hdr_buf[0] = HEADER_VERSION;
        hdr_buf[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        hdr_buf[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        self.aead.seal_in_place(&mut hdr_buf, &[]);
        out.extend_from_slice(&hdr_buf);
        if payload.is_empty() {
            return Ok(());
        }
        if padding_len == 0 {
            self.aead.seal_into(payload, &[], out);
            return Ok(());
        }
        let pad_start = out.len();
        out.resize(pad_start + padding_len, 0);
        self.aead.seal_into(payload, &[], out);
        let (padding, sealed) = out[pad_start..].split_at_mut(padding_len);
        fill_padding(padding, sealed);
        let n = padding.len().min(sealed.len());
        for i in (0..n).step_by(2) {
            std::mem::swap(&mut padding[i], &mut sealed[i]);
        }
        Ok(())
    }
}

/// 让「填充 + 密文」整体的 1 比特占比落在 0.4 / 1.6 附近（只在密文自身比例偏中间时这样做）。
fn fill_padding(padding: &mut [u8], cipher: &[u8]) {
    let counted = cipher.len() & !3;
    let ones: usize = cipher[..counted]
        .iter()
        .map(|b| b.count_ones() as usize)
        .sum();
    let zeros = 8 * cipher.len() as isize - ones as isize;
    if zeros <= 0 {
        fill_random(padding);
        return;
    }
    let ratio = ones as f64 / zeros as f64;
    if ratio <= 0.5 || ratio >= 1.6 {
        fill_random(padding);
        return;
    }
    let base = if (zeros as usize) < ones { 0.4 } else { 1.6 };
    let r = (SNELL_RNG.with(|rng| rng.borrow_mut().next_u32()) & 0x7fff_ffff) as f64;
    let target_ratio = base + r / 2_147_483_647.0 / 10.0;
    let total_bits = 8 * (padding.len() + cipher.len());
    let target_ones =
        (total_bits as f64 * (target_ratio / (target_ratio + 1.0)) - ones as f64) as isize;
    if target_ones < 0 || target_ones as usize > 8 * padding.len() {
        fill_random(padding);
        return;
    }
    fill_with_bit_count(padding, target_ones as usize);
}

fn fill_with_bit_count(padding: &mut [u8], one_bits: usize) {
    let total = 8 * padding.len();
    let mut bitset = vec![0u8; total];
    bitset[..one_bits].fill(1);
    SNELL_RNG.with(|rng| {
        let mut rng = rng.borrow_mut();
        let mut position = 0;
        let mut remaining = total;
        while remaining > 1 {
            let divisor = 0x7fff_ffff / remaining;
            let rand31 = (rng.next_u32() & 0x7fff_ffff) as usize;
            let swap = position + rand31 / (divisor + 1);
            bitset.swap(swap, position);
            position += 1;
            remaining -= 1;
        }
    });
    padding.fill(0);
    for (index, bit) in bitset.iter().enumerate() {
        if *bit == 1 {
            padding[index / 8] |= 1 << (index % 8);
        }
    }
}

pub(crate) struct Reader {
    aead: Option<Aead>,
    pending: Option<(usize, usize)>,
}

impl Reader {
    pub(crate) fn new() -> Self {
        Self {
            aead: None,
            pending: None,
        }
    }

    pub(crate) fn parse(&mut self, psk: &[u8], buf: &mut BytesMut) -> io::Result<Option<Frame>> {
        if self.aead.is_none() {
            if buf.len() < SALT {
                return Ok(None);
            }
            let salt: [u8; SALT] = buf[..SALT].try_into().unwrap();
            buf.advance(SALT);
            self.aead = Some(Aead::new(psk, &salt)?);
        }
        let aead = self.aead.as_mut().unwrap();
        if self.pending.is_none() {
            if buf.len() < HEADER_CIPHER {
                return Ok(None);
            }
            let header = aead
                .open_header(&buf[..HEADER_CIPHER], &[])
                .map_err(|_| invalid("snell: open record header"))?;
            buf.advance(HEADER_CIPHER);
            if header[0] != HEADER_VERSION {
                return Err(invalid("snell: bad header version"));
            }
            let padding = u16::from_be_bytes([header[3], header[4]]) as usize;
            let payload = u16::from_be_bytes([header[5], header[6]]) as usize;
            if payload == 0 && padding == 0 {
                return Ok(Some(Frame::Eof));
            }
            self.pending = Some((padding, payload));
        }
        let (padding_len, payload_len) = self.pending.unwrap();
        if payload_len == 0 {
            if buf.len() < padding_len {
                return Ok(None);
            }
            buf.advance(padding_len);
            self.pending = None;
            return Ok(Some(Frame::Eof));
        }
        let need = padding_len + payload_len + TAG;
        if buf.len() < need {
            return Ok(None);
        }
        let mut chunk = buf.split_to(need);
        self.pending = None;
        let (padding, sealed) = chunk.split_at_mut(padding_len);
        if padding_len > 0 {
            let n = padding.len().min(sealed.len());
            for i in (0..n).step_by(2) {
                std::mem::swap(&mut padding[i], &mut sealed[i]);
            }
        }
        let len = aead
            .open_in_place(sealed, &[])
            .map_err(|_| invalid("snell: open record payload"))?;
        chunk.advance(padding_len);
        chunk.truncate(len);
        Ok(Some(Frame::Data(chunk.freeze())))
    }
}

fn invalid(message: &str) -> io::Error {
    crate::invalid(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_roundtrip_with_initial_padding() {
        let mut writer = Writer::new(b"psk").unwrap();
        let mut reader = Reader::new();
        let mut wire = Vec::new();
        let first: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        writer.stream(&first, &mut wire).unwrap();
        writer.stream(&[1, 2, 3], &mut wire).unwrap();
        writer.zero(&mut wire).unwrap();
        let mut buf = BytesMut::from(&wire[..]);
        let mut got = Vec::new();
        loop {
            match reader.parse(b"psk", &mut buf).unwrap() {
                Some(Frame::Data(d)) => got.extend_from_slice(&d),
                Some(Frame::Eof) => break,
                None => panic!("short"),
            }
        }
        assert_eq!(&got[..3000], &first[..]);
        assert_eq!(&got[3000..], &[1, 2, 3]);
    }

    #[test]
    fn padding_bit_count() {
        let mut padding = vec![0u8; 64];
        fill_with_bit_count(&mut padding, 100);
        assert_eq!(padding.iter().map(|b| b.count_ones()).sum::<u32>(), 100);
    }

    #[test]
    fn packet_limit() {
        let mut writer = Writer::new(b"psk").unwrap();
        let mut out = Vec::new();
        writer.stream(&[0u8; 10], &mut out).unwrap();
        // 第一次写之后上限至少 1421 + 首条上限
        assert!(writer.packet(&[0u8; 2000], &mut out).is_ok());
        assert!(writer.packet(&[0u8; 20_000], &mut out).is_err());
    }
}
