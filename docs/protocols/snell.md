# Snell（`type: snell`）

取消安全性专项检查确认 UDP 发送在背压下取消会丢失密文尾部；修复及验证见 [Snell 专项检查](../../../docs/oryncore/audits/audit-snell-2026-10-05.md)。这不等于已证明旧测速日志的唯一根因。

实现在 `oryn-outbound/src/snell/`（`mod.rs`、`v4.rs`、`v5.rs`、`v6.rs`、`udp_shared.rs`），基础客户端记录层与请求格式移植自 sing-snell（commit 20f2eaec77c3 / bc5a12ac736f），v5 QUIC Proxy Mode 信封线格式对照 `missuo/opensnell`（GPL-3.0-or-later），出处见 Oryn_dev/docs/oryncore/provenance.md。

## 版本

| 配置 | 线格式与能力 | 说明 |
|---|---|---|
| `version: 4` | v4 记录层（TCP / UDP-over-TCP） | 支持 `obfs-opts`（`http`、`tls`、`shadow-tls`）与 `reuse`；不启用 QUIC Proxy Mode |
| `version: 5` | v4 兼容记录层（TCP / 非 QUIC UDP-over-TCP）+ **v5 QUIC Proxy Mode**（UDP-over-UDP） | 与 v4 明确剥离：`udp: true` 且检测到首包为 QUIC Initial（v1 / v2）时启用 QUIC Proxy Mode；支持 `obfs-opts`（`http`、`tls`、`shadow-tls`）与 `reuse` |
| `version: 6` | v6 记录层（`default` / `unshaped` / `unsafe-raw`） | 支持 v6 专属 `userkey`（ClientID，最多 255 字节）；无 `obfs-opts`，无 QUIC Proxy Mode |
| 缺省或 1–3 | — | 没有可用的独立对端（官方 snell-server 闭源），跳过节点并警告；mihomo 的缺省是 1 |

## 记录层与传输

- 密钥：Argon2id(PSK, 盐, t=3, m=8 KiB, p=1) 的前 16 字节，AES-128-GCM，nonce 为 12 字节小端计数器。每个方向各自的盐。
- **v4 / v5 TCP 与常规 UDP 记录层**：[盐] + 加密首部（版本 4、保留、填充长度、载荷长度）+ 填充 + 载荷密文。只有第一条记录带 256–511 字节初始填充，填充按密文的 0/1 比例生成并与密文按偶数下标交换。分块上限从约 1400 字节起，31 秒内连续写入每次增加 1421，直到 0x3fff。
- **v6 default**：画像由 BLAKE2b-256(固定种子 ‖ PSK) 派生，包括盐块（盐被打散在带前缀的块里）、每条记录的前缀长度与内容、填充长度（包括把帧长对齐到若干目标长度）、填充内容的四种生成器、填充与密文的三种交换方式、分块策略。全部是 PSK 与记录序号的确定函数，双方各自计算；Go 里的 64 位回绕运算在 Rust 里一律用 `wrapping_*`。首部与载荷分别以前缀 / 填充为附加数据认证。
- **v6 unshaped**：盐 + 无填充的 v4 式记录，记录最大 0xffff。`unsafe-raw`：明文首部 + 明文载荷，只应在另一层加密隧道里用。

## v5 QUIC Proxy Mode（UDP-over-UDP）

实现在 `oryn-outbound/src/snell/v5.rs`，仅在 `version: 5` 且 `udp: true` 时启用：

- **选择性触发**：`bind_udp` 返回延迟判别会话；收到首个上行数据报时检测其是否为 QUIC Initial 长包头（QUIC v1 `0x00000001` 类型 `0` 或 QUIC v2 `0x6b3343cf` 类型 `1`）。非 QUIC 流量（如 DNS、游戏、STUN）保持现有 UDP-over-TCP 路径（优先共用连接池，满载/冲突回退独占连接）。
- **独立 UDP 套接字**：每个 QUIC 会话经 `DatagramFactory`（支持直连 UDP 与 `dialer-proxy`）绑定独立本地 UDP 端口，直连 Snell 服务端同端口（`server:port`）的 UDP 监听，满足服务端按 `(client_src_ip, client_src_port)` 映射上游会话的语义。并发 QUIC Proxy 会话设硬上限 128；满载、域名/地址不可用、载荷超限或 UDP 绑定失败时自动回退到 UDP-over-TCP。
- **首包信封格式（Client → Server，仅首包）**：
  - `salt`（16 字节随机盐）→ `K = Argon2id(psk, salt, t=3, m=8 KiB, p=1)[:16]`
  - `hdr_cipher`（23 字节）= `AES-128-GCM(K, nonce=0, [0x04, 0, 0, 0, 0, payload_len_be], aad="")`
  - `pay_cipher`（`payload_len + 16` 字节）= `AES-128-GCM(K, nonce=1, payload, aad="")`
  - `payload` = `[0x01, 0x01, 0x00, host_len(1B), host, port_be(2B), inner_quic_packet]`
- **后续包**：服务端建立映射后，双向所有后续数据包均为**原始未封装 QUIC UDP 数据报**，不增加额外加解密开销与头部字节，不破坏 QUIC 路径 MTU 探测。
- **生命周期**：`network_changed` 通过 `SessionControl` 立刻取消所有活跃 QUIC Proxy 会话并释放套接字与名额；会话 `Drop` 时自动归还并发名额。

## 请求、回复与 `userkey`

- 请求：版本 1、命令（TCP `0x05` / UDP `0x06`）、客户端 ID 长度、客户端 ID 字节、TCP 目标（长度前缀主机名 + 端口）。请求与第一段数据在同一条记录里；服务端先说话的应用在读之前单独发出请求。
- **`userkey`（可选，v6 专属）**：配置 `userkey`（最多 255 字节）在 `version: 6` 下作为请求中的 `ClientID` 随每个 TCP（含 `reuse` 复用的每次请求）与 UDP 连接请求发送，供服务端区分多用户；在 v4 / v5 上配置 `userkey` 时发出警告并忽略。
- 回复是对端第一条记录的首字节：0 隧道（其后即数据）、2 错误（错误码 + 消息）。半关闭写零长记录，不关 TCP。

## `obfs-opts` 与 `client-fingerprint`

- `obfs-opts`（仅 v4 / v5；v6 忽略并警告）：
  - `mode: http` / `tls`：复用 `oryn-transport` 的 simple-obfs；默认 host 分别为 `bing.com` 与 `cloudfront.net`。
  - `mode: shadow-tls`：复用 `oryn-tls` 的 ShadowTLS v1 / v2 / v3（`host`、`password`、`version` 默认 2、`skip-cert-verify`、`alpn`），并将 `client-fingerprint` 接入外层 TLS 握手的浏览器 ClientHello 模板。
  - 其他未实现模式（如 `restls`、`jls`）跳过节点并警告。
- **`client-fingerprint`（可选，默认 `chrome`）**：接受标准浏览器指纹集合（`chrome`、`firefox`、`safari`、`ios`、`android`、`edge`、`360`、`qq`、`random`、`randomized`），非法值报配置错误。用于 TLS 混淆层（如 `obfs-opts.mode: shadow-tls`）的 ClientHello 伪装；在无 TLS 混淆的节点上保留解析结果，不再忽略并警告。

## reuse

**缺省开启（与 mihomo 的缺省 false 不同）**；写 `reuse: false` 才关闭。原因：云服务器常按「每秒新建连接数」限速（用户的两台轻量服务器实测约每秒 10 个、少量突发，Oryn、官方 sing-snell、mihomo 在 Mac 上结果一致：同时发 32 路时只有约 16 路成功，错开 100 ms 启动则全部成功），超出的连接在发出请求后被服务端直接关闭（`snell: no reply`）；复用把新建连接数降到并发数的量级，同样负载在 40 条/秒下全部成功，并省掉每个请求的一次 TCP 握手（空闲 Ping 低一个往返）。

`reuse: true` 时，双方都收到零长记录后这条 TCP 回到连接池给下一个请求用（同一 TCP 上的密码状态继续）。本端关闭而对端还没结束时，后台丢弃剩余数据直到零长记录（最多 0x80001 字节、10 秒），之后放回池。池最多 10 条、每条最长 180 秒；网络变化 / 唤醒时清空。

取出池内连接前先做一次非阻塞读探测：读到 EOF、错误或任何数据（空闲连接不应有）都视为已失效并丢弃，再尝试下一条，池空则新建。**新建连接被丢弃时的退避重试**：新建的连接在收到服务端回复之前被关闭 / 重置（EOF、ECONNRESET 等），会在新连接上重放已发出的明文，最多重试 4 次，退避 150 / 300 / 600 / 1200 ms 并带最多 50% 的随机抖动；超时、协议错误等不重试。复用来的连接在收到回复前失败时，新建一条连接并重放最多 64 KiB 明文一次。

## UDP（UDP-over-TCP）

**共用连接**：多个 UDP 会话共用每个出站最多 4 条 Snell UDP 连接（每条最多 128 个会话），按回包来源 `IP:端口` 分发，每个会话一个 64 包的有界队列；最后一个会话结束后连接保留 30 秒，网络变化 / 唤醒时清空。会话的目标在登记前先经完整 DNS 流程解析成 IP（优先 IPv4，与 mihomo 的 UDP 目标解析一致），所以回包归属没有歧义；同一条连接上同一个 `IP:端口` 只登记一个会话，冲突时换连接，都放不下或解析失败时回退到下面的独占连接。设计与取舍见 [plan-snell-udp-shared.md](../../../docs/oryncore/plans/plan-snell-udp-shared.md)。

**独占连接**：每个 UDP 会话新建一条连接：发 UDP 请求，读到回复后才收发数据报。包：命令 1 + 地址（IP：0 + 族 4/6 + 地址 + 端口；域名：长度 + 主机名 + 端口）+ 数据；回包：族 + IP + 端口 + 数据（v4 / v5 跳过其它族的记录）。超过记录上限的数据报直接丢弃（v4 / v5 的上限随分块状态变化）。

## 互通与限制

- sing-box 1.14 的 snell 入站：v5（obfs none / http / tls，reuse 开 / 关）与 v6（default / unshaped / unsafe-raw，reuse 开 / 关），TCP 10 B 与 70 KB、顺序短连接、16 条并发、UDP，错误 PSK。sing-box 的 v5 服务端用流式分块写 UDP 回包，超过约 1400 字节的回包会拆成两条记录，客户端（包括 Go 客户端）收不全；v6 每个数据报一条记录。sing-box 的入站要求 PSK 12–255 字节，客户端不检查。
- v5 QUIC Proxy Mode：通过单元测试覆盖真实 Surge v5.0.1 抓包信封格式、QUIC v1/v2 首包信封与后续 raw 双向转发、非 QUIC UDP 自动走 UDP-over-TCP、并发上限回退及网络切换清理；尚未针对真实外部 `snell-server v5.0.1` 做公网真机验证。
- v6 `userkey` 与 `shadow-tls` + `client-fingerprint`：已通过本机单元测试验证线格式编码（TCP/reuse/UDP ClientID）与 ShadowTLS 浏览器 ClientHello 握手互通。
