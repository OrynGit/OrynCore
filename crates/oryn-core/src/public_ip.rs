//! 公网 IP 查询：结果作为 ECS 附加在发往上游的 DNS 查询中。

use std::net::IpAddr;
use std::rc::{Rc, Weak};
use std::time::Duration;

use log::{debug, info};
use oryn_config::IpCidr;
use oryn_http::{get, Options, OutboundConnector};

use crate::context::{EngineCtx, RuntimeState};

const REFRESH: Duration = Duration::from_secs(30 * 60);

pub fn spawn(ctx: &Rc<EngineCtx>, state: &Rc<RuntimeState>) {
    match state.config.dns.public_ip_url.clone() {
        Some(url) => state.spawn(run(ctx.clone(), Rc::downgrade(state), url)),
        None => ctx.dns.set_public_ecs(None),
    }
}

async fn run(ctx: Rc<EngineCtx>, state: Weak<RuntimeState>, url: String) {
    let mut fail_streak: u32 = 0;
    let mut asleep = ctx.asleep.subscribe();
    loop {
        crate::context::wait_awake(&mut asleep).await;
        let Some(st) = state.upgrade() else { return };
        let direct = st.routing.outbounds[st.config.direct_index()].clone();
        drop(st);
        let opts = Options {
            timeout: Duration::from_secs(10),
            max_body: 1024,
            ..Options::default()
        };
        let ok = match get(&OutboundConnector(direct), &url, &opts).await {
            Ok(resp) if resp.is_success() => match parse_ip(&resp.body) {
                Some(ip) => {
                    let subnet = subnet_of(ip);
                    if ctx.dns.public_ecs() != Some(subnet) {
                        info!("public IP subnet for ECS: {subnet}");
                    }
                    ctx.dns.set_public_ecs(Some(subnet));
                    true
                }
                None => {
                    debug!("public IP lookup returned no IP address");
                    false
                }
            },
            Ok(resp) => {
                debug!("public IP lookup failed: HTTP {}", resp.status);
                false
            }
            Err(e) => {
                debug!("public IP lookup failed: {e}");
                false
            }
        };
        if ok {
            fail_streak = 0;
        } else {
            fail_streak = fail_streak.saturating_add(1);
        }
        // 启动或切网后短时失败按指数退避重试，避免 ECS 整段 30 分钟缺失。
        let delay = match fail_streak {
            0 => REFRESH,
            1 => Duration::from_secs(30),
            2 => Duration::from_secs(120),
            3 => Duration::from_secs(300),
            _ => REFRESH,
        };
        // 定期刷新；网络切换时提前刷新并重置退避
        let notify = ctx.public_ip_refresh.clone();
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = notify.notified() => {
                fail_streak = 0;
            }
        }
    }
}

fn parse_ip(body: &[u8]) -> Option<IpAddr> {
    String::from_utf8_lossy(body)
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// IPv4 取 /24，IPv6 取 /56。
pub fn subnet_of(ip: IpAddr) -> IpCidr {
    let prefix = if ip.is_ipv4() { 24 } else { 56 };
    IpCidr::parse(&format!("{ip}/{prefix}"))
        .expect("合法的网段")
        .network()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        assert_eq!(
            parse_ip(b" 203.0.113.9\n"),
            Some("203.0.113.9".parse().unwrap())
        );
        assert_eq!(parse_ip(b"<html>"), None);
        assert_eq!(
            subnet_of("203.0.113.9".parse().unwrap()),
            IpCidr::parse("203.0.113.0/24").unwrap()
        );
        assert!(
            subnet_of("2001:db8::1".parse().unwrap()).contains("2001:db8:0:ff::1".parse().unwrap())
        );
    }
}
