# lwIP 本地修改

来源：lwIP 2.2.1（`STABLE-2_2_1_RELEASE`，https://github.com/lwip-tcpip/lwip），BSD 许可证，见 `COPYING`。

只保留了 `src/core` 与 `src/include`，删除了 compat、altcp、apps 以及 PPP 源码（PPP 头文件保留，`init.c` 需要）。

| 文件 | 修改 | 原因 |
|---|---|---|
| `core/ipv4/ip4.c` `ip4_input_accept()` | 定义 `ORYN_ACCEPT_ALL` 时，接口 up 即接收 | 虚拟接口需要接收发往任意目的 IP 的数据包 |
| `core/ipv6/ip6.c` `ip6_input_accept()` | 同上 | 同上 |

所有修改都包在 `#ifdef ORYN_ACCEPT_ALL` 中，由 `oryn-netstack/build.rs` 定义。
| `include/lwip/tcp.h` `struct tcp_pcb`、`include/lwip/priv/tcp_priv.h` `tcp_ack()` | 定义 `ORYN_ACK_STRETCH` 时，已接收超过 `ORYN_ACK_BULK_SEGS` 个段的连接每 `ORYN_ACK_EVERY` 个段才确认一次（新连接仍每 2 个段），pcb 里多 3 字节计数 | 真机大流量上行时每秒十几万个 ACK 都要写线程发一次、内核入站线程处理一次 |
| `core/tcp.c` `tcp_seg_copy()` | 定义 `ORYN_ZERO_COPY_INPUT` 时，若输入段为栈上 `PBUF_FLAG_IS_CUSTOM`（零拷贝输入路径），仅在乱序入 `ooseq` 时复制 TCP 头与负载到独立 `PBUF_RAM` | 消除绝大多数顺序 TCP 输入包的 `pbuf_alloc`/`pbuf_take`/`pbuf_free` 堆分配与整包拷贝，同时保证乱序段持有独立内存 |
| `include/lwip/tcp.h` `struct tcp_pcb`、`core/tcp_out.c`、`core/tcp_in.c`、`core/tcp.c` | 定义 `ORYN_UNACKED_TAIL` 时，维护 `pcb->unacked_tail` 尾指针 | 512 KiB–1 MiB 发送缓冲下 `tcp_output()` 每次都线性遍历 `unacked` 寻找尾部；改为 O(1) 追加 |
| `include/lwip/tcp.h` `struct tcp_pcb`、`core/tcp_out.c`、`core/tcp_in.c`、`core/tcp.c` | 定义 `ORYN_UNSENT_TAIL` 时，维护 `pcb->unsent_tail` 尾指针 | 消除延迟合并批量写入、`tcp_send_fin`、`tcp_enqueue_flags` 与 `oryn_tcp_flush` 中的 O(N) 尾部遍历 |
| `include/lwip/tcp.h`、`include/lwip/priv/tcp_priv.h`、`core/tcp_in.c`、`core/tcp.c` | 定义 `ORYN_TCP_PCB_HASH` 时，维护 128 桶侵入式四元组哈希表加速 `tcp_active_pcbs` 查找 | 高并发（200–768 连接）下消除每入站 TCP 包的 O(N) 链表扫描 |
| `core/tcp.c` `tcp_recved()` | 定义 `ORYN_WND_UPDATE_ADAPTIVE` 时，在 `wnd_inflation >= TCP_WND_UPDATE_THRESHOLD` 或通告窗口低于 `4 * mss` 时发送窗口更新 | 配合 `TCP_WND_UPDATE_THRESHOLD = TCP_WND/4` 消除大流量上行双 ACK 风暴，同时避免 64 KiB 初始小窗口与零窗恢复停顿 |
| `core/timeouts.c`、`core/ipv4/ip4_frag.c`、`core/ipv6/ip6_frag.c`、`core/tcp.c`、`core/tcp_in.c`、`core/tcp_out.c` | 定义 `ORYN_DISABLE_ND6_TIMER` 与 `ORYN_ONDEMAND_TIMERS` 时，点对点 TUN 禁用 `nd6_tmr`，分片重组定时器仅在存在分片时运行，全部活跃连接处于静默 `ESTABLISHED` 且无 `poll` 回调时暂停 250ms `tcpip_tcp_timer`（收发/关闭/挂 `poll` 时立即重激活） | 消除 iOS 熄屏/待机状态下的 4 Hz / 1 Hz 永久 CPU 唤醒 |
