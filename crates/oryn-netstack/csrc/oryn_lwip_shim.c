/*
 * lwIP 与 Rust 之间的薄胶水层。
 *
 * 只做两件事：
 * 1. 创建唯一的虚拟接口，把 lwIP 输出的 IP 包交给 Rust；
 * 2. 包装 Rust 侧无法直接使用的 lwIP 宏与结构体字段。
 *
 * 所有函数只能在 Core 事件循环线程调用。
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <unistd.h>
#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif
#define ORYN_HAVE_MMAP 1
#else
#define ORYN_HAVE_MMAP 0
#endif

#if (defined(__aarch64__) || defined(_M_ARM64)) && (!defined(__BYTE_ORDER__) || __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#include <arm_neon.h>
#define ORYN_ARM64_NEON 1
#else
#define ORYN_ARM64_NEON 0
#endif

#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/ip.h"
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/timeouts.h"

/* 编译期硬断言：防止 lwIP opt.h/tcp_priv.h 静默覆写关键性能宏 */
_Static_assert(TCP_CHECKSUM_ON_COPY == 1, "TCP_CHECKSUM_ON_COPY must be active");
_Static_assert(PBUF_LINK_HLEN == 4, "PBUF_LINK_HLEN must be 4 for utun AF header");

/* ============================================================================
 * 单线程 O(1) 分级 Slab 分配器（lwIP MEM_CUSTOM_ALLOCATOR）
 *
 * 所有 lwIP 调用均固定在事件循环单线程上，无需锁与原子操作：
 * - 6 档大小覆盖 ACK / 1500 MTU / 4064 MTU 全尺寸 TCP pbuf，均 16 字节对齐；
 * - 按需 mmap 64 KiB slab，总映射 + 大块分配严格受限于 MEM_SIZE（4 MiB）；
 * - 活跃传输期空 slab 留在 g_empty 供 O(1) 复用，零 syscall / 零 madvise；
 * - 跨档位触发上限、内存压力或重置时 munmap 空 slab，立即归还物理页。
 * ============================================================================ */

#define ORYN_MEM_LIMIT      ((size_t)MEM_SIZE)
#define ORYN_SLAB_SIZE      ((size_t)(64 * 1024))
#define ORYN_SLAB_HDR_SIZE  ((size_t)64)
#define ORYN_NUM_CLASSES    6

static const size_t ORYN_CLASS_SIZES[ORYN_NUM_CLASSES] = {
  128, 256, 512, 1024, 1600, 4224
};

struct OrynSlab {
  struct OrynSlab *prev;
  struct OrynSlab *next;
  void *free_head;
  uint16_t cls;
  uint16_t used;
  uint16_t cap;
};

struct OrynSlotHdr {
  struct OrynSlab *slab; /* NULL 表示超大块直映分配 */
  size_t large_len;      /* 仅 slab == NULL 时有效：mmap 总长度 */
};

static struct OrynSlab *g_partial[ORYN_NUM_CLASSES];
static struct OrynSlab *g_empty[ORYN_NUM_CLASSES];
static struct OrynSlab *g_full[ORYN_NUM_CLASSES];
static size_t g_mem_mapped = 0;
static size_t g_mem_used = 0;
static size_t g_mem_peak_used = 0;
static size_t g_mem_peak_mapped = 0;

static inline int oryn_size_class(size_t size)
{
  if (size <= 512) {
    if (size <= 128) return 0;
    if (size <= 256) return 1;
    return 2;
  }
  if (size <= 1600) {
    return (size <= 1024) ? 3 : 4;
  }
  if (size <= 4224) {
    return 5;
  }
  return -1;
}

static inline void slab_push(struct OrynSlab **head, struct OrynSlab *s)
{
  s->prev = NULL;
  s->next = *head;
  if (*head != NULL) {
    (*head)->prev = s;
  }
  *head = s;
}

static inline void slab_unlink(struct OrynSlab **head, struct OrynSlab *s)
{
  if (s->prev != NULL) {
    s->prev->next = s->next;
  } else {
    *head = s->next;
  }
  if (s->next != NULL) {
    s->next->prev = s->prev;
  }
  s->prev = NULL;
  s->next = NULL;
}

static void *oryn_os_map(size_t len)
{
#if ORYN_HAVE_MMAP
  void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  return (p == MAP_FAILED) ? NULL : p;
#else
  return malloc(len);
#endif
}

static void oryn_os_unmap(void *p, size_t len)
{
#if ORYN_HAVE_MMAP
  munmap(p, len);
#else
  (void)len;
  free(p);
#endif
}

static size_t oryn_page_size(void)
{
  static size_t cached = 0;
  if (cached == 0) {
#if ORYN_HAVE_MMAP
    long ps = sysconf(_SC_PAGESIZE);
    cached = (ps > 0) ? (size_t)ps : 4096;
#else
    cached = 4096;
#endif
  }
  return cached;
}

static int oryn_reclaim_one_empty_slab(void)
{
  for (int i = ORYN_NUM_CLASSES - 1; i >= 0; i--) {
    struct OrynSlab *s = g_empty[i];
    if (s != NULL) {
      slab_unlink(&g_empty[i], s);
      oryn_os_unmap(s, ORYN_SLAB_SIZE);
      g_mem_mapped -= ORYN_SLAB_SIZE;
      return 1;
    }
  }
  return 0;
}

static struct OrynSlab *oryn_new_slab(int cls)
{
  while (g_mem_mapped + ORYN_SLAB_SIZE > ORYN_MEM_LIMIT) {
    if (!oryn_reclaim_one_empty_slab()) {
      return NULL;
    }
  }
  uint8_t *base = (uint8_t *)oryn_os_map(ORYN_SLAB_SIZE);
  if (base == NULL) {
    return NULL;
  }
  g_mem_mapped += ORYN_SLAB_SIZE;
  if (g_mem_mapped > g_mem_peak_mapped) {
    g_mem_peak_mapped = g_mem_mapped;
  }
  struct OrynSlab *s = (struct OrynSlab *)(void *)base;
  s->prev = NULL;
  s->next = NULL;
  s->cls = (uint16_t)cls;
  s->used = 0;

  const size_t slot_usable = ORYN_CLASS_SIZES[cls];
  const size_t stride = sizeof(struct OrynSlotHdr) + slot_usable;
  const size_t count = (ORYN_SLAB_SIZE - ORYN_SLAB_HDR_SIZE) / stride;
  s->cap = (uint16_t)count;

  void *head = NULL;
  for (size_t i = count; i-- > 0;) {
    uint8_t *cursor = base + ORYN_SLAB_HDR_SIZE + i * stride;
    struct OrynSlotHdr *hdr = (struct OrynSlotHdr *)(void *)cursor;
    hdr->slab = s;
    hdr->large_len = 0;
    void *payload = (void *)(hdr + 1);
    *(void **)payload = head;
    head = payload;
  }
  s->free_head = head;
  return s;
}

void *oryn_lwip_mem_malloc(size_t size)
{
  if (size == 0) {
    return NULL;
  }
  int cls = oryn_size_class(size);
  if (cls >= 0) {
    struct OrynSlab *s = g_partial[cls];
    if (s == NULL) {
      s = g_empty[cls];
      if (s != NULL) {
        slab_unlink(&g_empty[cls], s);
        slab_push(&g_partial[cls], s);
      } else {
        s = oryn_new_slab(cls);
        if (s == NULL) {
          return NULL;
        }
        slab_push(&g_partial[cls], s);
      }
    }
    void *ptr = s->free_head;
    s->free_head = *(void **)ptr;
    s->used++;
    if (s->free_head == NULL) {
      slab_unlink(&g_partial[cls], s);
      slab_push(&g_full[cls], s);
    }
    g_mem_used += ORYN_CLASS_SIZES[cls];
    if (g_mem_used > g_mem_peak_used) {
      g_mem_peak_used = g_mem_used;
    }
    return ptr;
  }

  /* 罕见超大块（> 4224 B，如 IP 分片重组大包）：直接按页映射，共享同一 4 MiB 上限 */
  size_t ps = oryn_page_size();
  size_t need = sizeof(struct OrynSlotHdr) + size;
  if (need < size) {
    return NULL;
  }
  size_t total = (need + ps - 1) & ~(ps - 1);
  if (total < need) {
    return NULL;
  }
  while (g_mem_mapped + total > ORYN_MEM_LIMIT) {
    if (!oryn_reclaim_one_empty_slab()) {
      return NULL;
    }
  }
  struct OrynSlotHdr *hdr = (struct OrynSlotHdr *)oryn_os_map(total);
  if (hdr == NULL) {
    return NULL;
  }
  hdr->slab = NULL;
  hdr->large_len = total;
  g_mem_mapped += total;
  if (g_mem_mapped > g_mem_peak_mapped) {
    g_mem_peak_mapped = g_mem_mapped;
  }
  g_mem_used += total;
  if (g_mem_used > g_mem_peak_used) {
    g_mem_peak_used = g_mem_used;
  }
  return (void *)(hdr + 1);
}

void *oryn_lwip_mem_calloc(size_t count, size_t size)
{
  if (count == 0 || size == 0) {
    return NULL;
  }
  if (count > SIZE_MAX / size) {
    return NULL;
  }
  size_t total = count * size;
  void *p = oryn_lwip_mem_malloc(total);
  if (p != NULL) {
    memset(p, 0, total);
  }
  return p;
}

void oryn_lwip_mem_free(void *ptr)
{
  if (ptr == NULL) {
    return;
  }
  struct OrynSlotHdr *hdr = ((struct OrynSlotHdr *)ptr) - 1;
  struct OrynSlab *s = hdr->slab;
  if (s == NULL) {
    size_t total = hdr->large_len;
    g_mem_used -= total;
    g_mem_mapped -= total;
    oryn_os_unmap(hdr, total);
    return;
  }
  int cls = (int)s->cls;
  int was_full = (s->free_head == NULL);
  *(void **)ptr = s->free_head;
  s->free_head = ptr;
  s->used--;
  g_mem_used -= ORYN_CLASS_SIZES[cls];
  if (s->used == 0) {
    if (was_full) {
      slab_unlink(&g_full[cls], s);
    } else {
      slab_unlink(&g_partial[cls], s);
    }
    slab_push(&g_empty[cls], s);
  } else if (was_full) {
    slab_unlink(&g_full[cls], s);
    slab_push(&g_partial[cls], s);
  }
}

/* 释放各档位中超出 keep_per_class 的空 slab，立即归还物理内存页。 */
void oryn_lwip_mem_trim(int keep_per_class)
{
  if (keep_per_class < 0) {
    keep_per_class = 0;
  }
  for (int i = 0; i < ORYN_NUM_CLASSES; i++) {
    int kept = 0;
    struct OrynSlab *s = g_empty[i];
    while (s != NULL) {
      struct OrynSlab *next = s->next;
      if (kept < keep_per_class) {
        kept++;
      } else {
        slab_unlink(&g_empty[i], s);
        oryn_os_unmap(s, ORYN_SLAB_SIZE);
        g_mem_mapped -= ORYN_SLAB_SIZE;
      }
      s = next;
    }
  }
}

/* 诊断统计：[used, mapped, peak_used, peak_mapped]。 */
void oryn_lwip_mem_stats(uint64_t *out)
{
  out[0] = (uint64_t)g_mem_used;
  out[1] = (uint64_t)g_mem_mapped;
  out[2] = (uint64_t)g_mem_peak_used;
  out[3] = (uint64_t)g_mem_peak_mapped;
}

/* ============================================================================
 * 校验和与单遍复制校验和（ARM64 NEON / 便携 64 位宽累加）
 *
 * 与 lwIP LWIP_CHKSUM 约定一致：返回未按位取反的主机字节序 16 位反码和。
 * ============================================================================ */

static inline uint16_t oryn_fold_u64(uint64_t sum)
{
  sum = (sum & 0xFFFFFFFFULL) + (sum >> 32);
  sum = (sum & 0xFFFFULL) + (sum >> 16);
  sum = (sum & 0xFFFFULL) + (sum >> 16);
  sum = (sum & 0xFFFFULL) + (sum >> 16);
  return (uint16_t)sum;
}

uint16_t oryn_lwip_chksum(const void *dataptr, int len)
{
  if (len <= 0) {
    return 0;
  }
  const uint8_t *s = (const uint8_t *)dataptr;
  size_t n = (size_t)len;
  uint64_t sum = 0;

#if ORYN_ARM64_NEON
  if (n >= 16) {
    uint32x4_t a0 = vdupq_n_u32(0);
    uint32x4_t a1 = vdupq_n_u32(0);
    uint32x4_t a2 = vdupq_n_u32(0);
    uint32x4_t a3 = vdupq_n_u32(0);
    while (n >= 64) {
      a0 = vpadalq_u16(a0, vreinterpretq_u16_u8(vld1q_u8(s)));
      a1 = vpadalq_u16(a1, vreinterpretq_u16_u8(vld1q_u8(s + 16)));
      a2 = vpadalq_u16(a2, vreinterpretq_u16_u8(vld1q_u8(s + 32)));
      a3 = vpadalq_u16(a3, vreinterpretq_u16_u8(vld1q_u8(s + 48)));
      s += 64;
      n -= 64;
    }
    while (n >= 16) {
      a0 = vpadalq_u16(a0, vreinterpretq_u16_u8(vld1q_u8(s)));
      s += 16;
      n -= 16;
    }
    uint64x2_t s64 = vpadalq_u32(vpadalq_u32(vdupq_n_u64(0), a0), a1);
    s64 = vpadalq_u32(s64, a2);
    s64 = vpadalq_u32(s64, a3);
    sum = vgetq_lane_u64(s64, 0) + vgetq_lane_u64(s64, 1);
  }
  while (n >= 4) {
    uint32_t w;
    memcpy(&w, s, 4);
    sum += w;
    s += 4;
    n -= 4;
  }
  if (n >= 2) {
    uint16_t w;
    memcpy(&w, s, 2);
    sum += w;
    s += 2;
    n -= 2;
  }
  if (n == 1) {
    sum += (uint64_t)(*s);
  }
  return oryn_fold_u64(sum);
#elif !defined(__BYTE_ORDER__) || __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  while (n >= 8) {
    uint32_t w0, w1;
    memcpy(&w0, s, 4);
    memcpy(&w1, s + 4, 4);
    sum += w0;
    sum += w1;
    s += 8;
    n -= 8;
  }
  if (n >= 4) {
    uint32_t w;
    memcpy(&w, s, 4);
    sum += w;
    s += 4;
    n -= 4;
  }
  if (n >= 2) {
    uint16_t w;
    memcpy(&w, s, 2);
    sum += w;
    s += 2;
    n -= 2;
  }
  if (n == 1) {
    sum += (uint64_t)(*s);
  }
  return oryn_fold_u64(sum);
#else
  while (n >= 2) {
    sum += ((uint64_t)s[0] << 8) | s[1];
    s += 2;
    n -= 2;
  }
  if (n == 1) {
    sum += (uint64_t)s[0] << 8;
  }
  return lwip_htons(oryn_fold_u64(sum));
#endif
}

uint16_t oryn_lwip_chksum_copy(void *dst, const void *src, uint16_t len)
{
  if (len == 0) {
    return 0;
  }
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  size_t n = (size_t)len;
  uint64_t sum = 0;

#if ORYN_ARM64_NEON
  if (n >= 16) {
    uint32x4_t a0 = vdupq_n_u32(0);
    uint32x4_t a1 = vdupq_n_u32(0);
    uint32x4_t a2 = vdupq_n_u32(0);
    uint32x4_t a3 = vdupq_n_u32(0);
    while (n >= 64) {
      uint8x16_t v0 = vld1q_u8(s);
      uint8x16_t v1 = vld1q_u8(s + 16);
      uint8x16_t v2 = vld1q_u8(s + 32);
      uint8x16_t v3 = vld1q_u8(s + 48);
      vst1q_u8(d, v0);
      vst1q_u8(d + 16, v1);
      vst1q_u8(d + 32, v2);
      vst1q_u8(d + 48, v3);
      a0 = vpadalq_u16(a0, vreinterpretq_u16_u8(v0));
      a1 = vpadalq_u16(a1, vreinterpretq_u16_u8(v1));
      a2 = vpadalq_u16(a2, vreinterpretq_u16_u8(v2));
      a3 = vpadalq_u16(a3, vreinterpretq_u16_u8(v3));
      s += 64;
      d += 64;
      n -= 64;
    }
    while (n >= 16) {
      uint8x16_t v = vld1q_u8(s);
      vst1q_u8(d, v);
      a0 = vpadalq_u16(a0, vreinterpretq_u16_u8(v));
      s += 16;
      d += 16;
      n -= 16;
    }
    uint64x2_t s64 = vpadalq_u32(vpadalq_u32(vdupq_n_u64(0), a0), a1);
    s64 = vpadalq_u32(s64, a2);
    s64 = vpadalq_u32(s64, a3);
    sum = vgetq_lane_u64(s64, 0) + vgetq_lane_u64(s64, 1);
  }
  while (n >= 4) {
    uint32_t w;
    memcpy(&w, s, 4);
    memcpy(d, &w, 4);
    sum += w;
    s += 4;
    d += 4;
    n -= 4;
  }
  if (n >= 2) {
    uint16_t w;
    memcpy(&w, s, 2);
    memcpy(d, &w, 2);
    sum += w;
    s += 2;
    d += 2;
    n -= 2;
  }
  if (n == 1) {
    uint8_t b = *s;
    *d = b;
    sum += (uint64_t)b;
  }
  return oryn_fold_u64(sum);
#elif !defined(__BYTE_ORDER__) || __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  while (n >= 8) {
    uint32_t w0, w1;
    memcpy(&w0, s, 4);
    memcpy(&w1, s + 4, 4);
    memcpy(d, &w0, 4);
    memcpy(d + 4, &w1, 4);
    sum += w0;
    sum += w1;
    s += 8;
    d += 8;
    n -= 8;
  }
  if (n >= 4) {
    uint32_t w;
    memcpy(&w, s, 4);
    memcpy(d, &w, 4);
    sum += w;
    s += 4;
    d += 4;
    n -= 4;
  }
  if (n >= 2) {
    uint16_t w;
    memcpy(&w, s, 2);
    memcpy(d, &w, 2);
    sum += w;
    s += 2;
    d += 2;
    n -= 2;
  }
  if (n == 1) {
    uint8_t b = *s;
    *d = b;
    sum += (uint64_t)b;
  }
  return oryn_fold_u64(sum);
#else
  memcpy(dst, src, len);
  return oryn_lwip_chksum(dst, (int)len);
#endif
}

/* 输出回调直接拿到 pbuf 链，由接收方一次性拷进自己的缓冲（少一次经静态中转区的整包拷贝）。 */
typedef void (*oryn_output_fn)(void *ctx, const struct pbuf *p);
/* 零拷贝输出回调：p 已 pbuf_ref(p)，data 指向 payload - 4（已写入 4 字节大端 AF 头），len = tot_len + 4。 */
typedef void (*oryn_output_zc_fn)(void *ctx, struct pbuf *p, const uint8_t *data, uint16_t len);

static struct netif g_netif;
static int g_initialized = 0;
static oryn_output_fn g_output = NULL;
static oryn_output_zc_fn g_output_zc = NULL;
static void *g_output_ctx = NULL;
static int g_zc_tx_enabled = 0;
static uint32_t g_af_v4_be = 0;
static uint32_t g_af_v6_be = 0;

void oryn_lwip_set_zero_copy_tx(int enabled, oryn_output_zc_fn zc_cb, uint32_t af_v4_be, uint32_t af_v6_be)
{
  g_zc_tx_enabled = (enabled && zc_cb != NULL) ? 1 : 0;
  g_output_zc = zc_cb;
  g_af_v4_be = af_v4_be;
  g_af_v6_be = af_v6_be;
}

static inline int oryn_pbuf_can_zc_tx(const struct pbuf *p)
{
  if (p == NULL || p->next != NULL || p->len != p->tot_len || p->len == 0) {
    return 0;
  }
  /* 仅对 PBUF_RAM（非 custom）执行零拷贝：struct pbuf 与 payload 连续且前缀有 PBUF_LINK_HLEN=4 余量。 */
  if ((p->type_internal & (PBUF_TYPE_FLAG_STRUCT_DATA_CONTIGUOUS | PBUF_TYPE_ALLOC_SRC_MASK)) !=
      (PBUF_TYPE_FLAG_STRUCT_DATA_CONTIGUOUS | PBUF_TYPE_ALLOC_SRC_MASK_STD_HEAP)) {
    return 0;
  }
  if ((p->flags & PBUF_FLAG_IS_CUSTOM) != 0) {
    return 0;
  }
  uintptr_t base = (uintptr_t)p + LWIP_MEM_ALIGN_SIZE(sizeof(struct pbuf));
  uintptr_t pay = (uintptr_t)p->payload;
  return (pay >= base + 4) ? 1 : 0;
}

static err_t oryn_netif_output_pbuf(struct pbuf *p, uint32_t af_be)
{
  if (g_zc_tx_enabled && oryn_pbuf_can_zc_tx(p)) {
    uint8_t *hdr = ((uint8_t *)p->payload) - 4;
    memcpy(hdr, &af_be, 4);
    pbuf_ref(p);
    g_output_zc(g_output_ctx, p, hdr, (uint16_t)(p->tot_len + 4));
    return ERR_OK;
  }
  if (g_output == NULL) {
    return ERR_OK;
  }
  g_output(g_output_ctx, p);
  return ERR_OK;
}

static err_t oryn_netif_output4(struct netif *netif, struct pbuf *p, const ip4_addr_t *addr)
{
  LWIP_UNUSED_ARG(netif);
  LWIP_UNUSED_ARG(addr);
  return oryn_netif_output_pbuf(p, g_af_v4_be);
}

static err_t oryn_netif_output6(struct netif *netif, struct pbuf *p, const ip6_addr_t *addr)
{
  LWIP_UNUSED_ARG(netif);
  LWIP_UNUSED_ARG(addr);
  return oryn_netif_output_pbuf(p, g_af_v6_be);
}

#ifdef ORYN_TCP_PCB_HASH
#define ORYN_TCP_HASH_BUCKETS 128U
#define ORYN_TCP_HASH_MASK    (ORYN_TCP_HASH_BUCKETS - 1U)

static struct tcp_pcb *g_tcp_hash[ORYN_TCP_HASH_BUCKETS];

static inline uint32_t oryn_tcp_hash_idx(u16_t remote_port, u16_t local_port,
                                         const ip_addr_t *remote_ip, const ip_addr_t *local_ip)
{
  uint32_t h = ((uint32_t)remote_port << 16) ^ (uint32_t)local_port;
#if LWIP_IPV6
  if (IP_IS_V6_VAL(*remote_ip)) {
    const ip6_addr_t *r6 = ip_2_ip6(remote_ip);
    const ip6_addr_t *l6 = ip_2_ip6(local_ip);
    h ^= r6->addr[0] ^ r6->addr[1] ^ r6->addr[2] ^ r6->addr[3];
    h ^= l6->addr[0] ^ l6->addr[1] ^ l6->addr[2] ^ l6->addr[3];
  } else
#endif
  {
    h ^= ip_2_ip4(remote_ip)->addr;
    h ^= ip_2_ip4(local_ip)->addr;
  }
  h ^= h >> 16;
  h *= 0x85ebca6bU;
  h ^= h >> 13;
  return h & ORYN_TCP_HASH_MASK;
}

void oryn_tcp_hash_insert(struct tcp_pcb *pcb)
{
  if (pcb == NULL || pcb->oryn_in_hash) {
    return;
  }
  uint32_t idx = oryn_tcp_hash_idx(pcb->remote_port, pcb->local_port, &pcb->remote_ip, &pcb->local_ip);
  pcb->oryn_hash_next = g_tcp_hash[idx];
  g_tcp_hash[idx] = pcb;
  pcb->oryn_in_hash = 1;
}

void oryn_tcp_hash_remove(struct tcp_pcb *pcb)
{
  if (pcb == NULL || !pcb->oryn_in_hash) {
    return;
  }
  uint32_t idx = oryn_tcp_hash_idx(pcb->remote_port, pcb->local_port, &pcb->remote_ip, &pcb->local_ip);
  struct tcp_pcb **cur = &g_tcp_hash[idx];
  while (*cur != NULL) {
    if (*cur == pcb) {
      *cur = pcb->oryn_hash_next;
      pcb->oryn_hash_next = NULL;
      pcb->oryn_in_hash = 0;
      return;
    }
    cur = &(*cur)->oryn_hash_next;
  }
  pcb->oryn_hash_next = NULL;
  pcb->oryn_in_hash = 0;
}

struct tcp_pcb *oryn_tcp_hash_lookup(u16_t remote_port, u16_t local_port,
                                     const ip_addr_t *remote_ip, const ip_addr_t *local_ip,
                                     u8_t netif_idx)
{
  uint32_t idx = oryn_tcp_hash_idx(remote_port, local_port, remote_ip, local_ip);
  for (struct tcp_pcb *pcb = g_tcp_hash[idx]; pcb != NULL; pcb = pcb->oryn_hash_next) {
    if ((pcb->netif_idx != NETIF_NO_INDEX) && (pcb->netif_idx != netif_idx)) {
      continue;
    }
    if (pcb->remote_port == remote_port &&
        pcb->local_port == local_port &&
        ip_addr_eq(&pcb->remote_ip, remote_ip) &&
        ip_addr_eq(&pcb->local_ip, local_ip)) {
      return pcb;
    }
  }
  return NULL;
}
#endif /* ORYN_TCP_PCB_HASH */

#ifdef ORYN_ONDEMAND_TIMERS
int oryn_tcp_any_pcb_needs_timer(void)
{
  if (tcp_tw_pcbs != NULL) {
    return 1;
  }
  for (struct tcp_pcb *pcb = tcp_active_pcbs; pcb != NULL; pcb = pcb->next) {
    if (pcb->state != ESTABLISHED ||
        pcb->unacked != NULL ||
        pcb->unsent != NULL ||
        pcb->refused_data != NULL ||
        pcb->rtime >= 0 ||
        pcb->persist_backoff > 0 ||
        (pcb->flags & (TF_ACK_DELAY | TF_ACK_NOW | TF_FIN | TF_NAGLEMEMERR)) != 0
#if TCP_QUEUE_OOSEQ
        || pcb->ooseq != NULL
#endif
#if LWIP_CALLBACK_API
        || pcb->poll != NULL
#endif
    ) {
      return 1;
    }
  }
  return 0;
}
#endif /* ORYN_ONDEMAND_TIMERS */

static err_t oryn_netif_init(struct netif *netif)
{
  netif->name[0] = 'o';
  netif->name[1] = 'r';
  netif->output = oryn_netif_output4;
  netif->output_ip6 = oryn_netif_output6;
  return ERR_OK;
}

struct netif *oryn_lwip_route4(const ip4_addr_t *src, const ip4_addr_t *dest)
{
  LWIP_UNUSED_ARG(src);
  LWIP_UNUSED_ARG(dest);
  return &g_netif;
}

struct netif *oryn_lwip_route6(const ip6_addr_t *src, const ip6_addr_t *dest)
{
  LWIP_UNUSED_ARG(src);
  LWIP_UNUSED_ARG(dest);
  return &g_netif;
}

/* 进程内只初始化一次 lwIP；之后只更新输出回调与 MTU。 */
void oryn_lwip_setup(uint16_t mtu, oryn_output_fn output, void *ctx)
{
  if (!g_initialized) {
    lwip_init();
    netif_add_noaddr(&g_netif, NULL, oryn_netif_init, ip_input);
    netif_set_default(&g_netif);
    netif_set_up(&g_netif);
    netif_set_link_up(&g_netif);
    g_initialized = 1;
  }
  g_netif.mtu = mtu;
#if LWIP_IPV6
  g_netif.mtu6 = mtu;
#endif
  g_output = output;
  g_output_ctx = ctx;
}

/* 输入一个 IP 包。数据会被复制，调用返回后即可释放。 */
int8_t oryn_lwip_input(const uint8_t *data, size_t len)
{
  if (len == 0 || len > 0xFFFF) {
    return ERR_VAL;
  }
  struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_RAM);
  if (p == NULL) {
    return ERR_MEM;
  }
  if (pbuf_take(p, data, (u16_t)len) != ERR_OK) {
    pbuf_free(p);
    return ERR_BUF;
  }
  err_t err = g_netif.input(p, &g_netif);
  if (err != ERR_OK) {
    pbuf_free(p);
  }
  return err;
}

#ifdef ORYN_ZERO_COPY_INPUT
static void oryn_stack_pbuf_free(struct pbuf *p)
{
  /* 栈上临时 custom pbuf，在 g_netif.input 返回前释放完毕。 */
  LWIP_UNUSED_ARG(p);
}

/* 零拷贝输入未分片的 TCP 包：仅把 IP+TCP 头（<=128 字节）复制到栈上供 tcp_input 原地改字节序，
 * 负载直接只读引用输入切片；正常顺序到达在 on_recv 中一步拷入 RecvBuffer，乱序时由
 * tcp_seg_copy 复制到独立 PBUF_RAM。返回前断言栈上 pbuf 均已释放。 */
int8_t oryn_lwip_input_tcp(const uint8_t *data, size_t len, uint16_t hdr_len)
{
  if (len == 0 || len > 0xFFFF) {
    return ERR_VAL;
  }
  if (hdr_len < 40 || hdr_len > 128 || (size_t)hdr_len > len) {
    return oryn_lwip_input(data, len);
  }
  uint64_t hdr_storage[16];
  memcpy(hdr_storage, data, hdr_len);

  struct pbuf_custom hdr_pc;
  hdr_pc.custom_free_function = oryn_stack_pbuf_free;
  struct pbuf *p = pbuf_alloced_custom(
    PBUF_RAW, hdr_len, PBUF_REF, &hdr_pc, hdr_storage, (u16_t)sizeof(hdr_storage)
  );
  if (p == NULL) {
    return oryn_lwip_input(data, len);
  }

  struct pbuf_custom pay_pc;
  int has_payload = (len > (size_t)hdr_len);
  if (has_payload) {
    uint16_t pay_len = (uint16_t)(len - (size_t)hdr_len);
    pay_pc.custom_free_function = oryn_stack_pbuf_free;
    struct pbuf *pay = pbuf_alloced_custom(
      PBUF_RAW, pay_len, PBUF_REF, &pay_pc, (void *)(data + hdr_len), pay_len
    );
    if (pay == NULL) {
      return oryn_lwip_input(data, len);
    }
    p->next = pay;
    p->tot_len = (u16_t)len;
  }

  err_t err = g_netif.input(p, &g_netif);
  if (err != ERR_OK) {
    pbuf_free(p);
  }
  LWIP_ASSERT("oryn_lwip_input_tcp: hdr_pbuf leaked", hdr_pc.pbuf.ref == 0);
  if (has_payload) {
    LWIP_ASSERT("oryn_lwip_input_tcp: pay_pbuf leaked", pay_pc.pbuf.ref == 0);
  }
  return err;
}
#else
int8_t oryn_lwip_input_tcp(const uint8_t *data, size_t len, uint16_t hdr_len)
{
  LWIP_UNUSED_ARG(hdr_len);
  return oryn_lwip_input(data, len);
}
#endif

/* 一次性复制整条 pbuf 链，跳过空节点（零拷贝输入路径中头部 pbuf 剥离后 len == 0）。 */
uint16_t oryn_pbuf_copy_all(const struct pbuf *p, void *dst)
{
  uint8_t *out = (uint8_t *)dst;
  uint16_t copied = 0;
  for (const struct pbuf *q = p; q != NULL; q = q->next) {
    if (q->len > 0) {
      memcpy(out, q->payload, q->len);
      out += q->len;
      copied = (uint16_t)(copied + q->len);
    }
  }
  return copied;
}

/* ACK 拉长（lwIP 补丁 ORYN_ACK_STRETCH）会让不足 ORYN_ACK_EVERY 个段的尾巴等 250 ms 的慢定时器才确认，发送端的重传
 * 定时器先到期就会伪重传并砍拥塞窗口（真机单流上行偶发掉到 4.5 Gbps、发送端 18 个重传而没有任何丢包计数）。
 * Core 每批输入处理完调用这里：有延迟确认挂着就立即发出去，吞吐期间仍是每 8 段一个 ACK，批尾不再等定时器。 */
u8_t oryn_ack_dirty = 0;

void oryn_lwip_flush_acks(void)
{
  if (oryn_ack_dirty) {
    oryn_ack_dirty = 0;
    tcp_fasttmr();
  }
}

int oryn_lwip_has_pending_acks(void)
{
  return oryn_ack_dirty ? 1 : 0;
}

void oryn_lwip_check_timeouts(void)
{
  sys_check_timeouts();
}

uint32_t oryn_lwip_sleeptime(void)
{
  return sys_timeouts_sleeptime();
}

/* 在任意地址的指定端口上监听（IPv4 + IPv6）。失败返回 NULL。 */
struct tcp_pcb *oryn_tcp_listen(uint16_t port, void *arg, tcp_accept_fn accept)
{
  struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
  if (pcb == NULL) {
    return NULL;
  }
  ip_set_option(pcb, SOF_REUSEADDR);
  if (tcp_bind(pcb, IP_ANY_TYPE, port) != ERR_OK) {
    tcp_abort(pcb);
    return NULL;
  }
  struct tcp_pcb *lpcb = tcp_listen_with_backlog(pcb, TCP_DEFAULT_LISTEN_BACKLOG);
  if (lpcb == NULL) {
    tcp_abort(pcb);
    return NULL;
  }
  tcp_arg(lpcb, arg);
  tcp_accept(lpcb, accept);
  return lpcb;
}

/* 注意：lwIP 的 tcp_sndbuf() 宏把结果截成 16 位（最大 65535），窗口缩放下必须直接读 snd_buf。 */
uint32_t oryn_tcp_sndbuf(const struct tcp_pcb *pcb)
{
  return (uint32_t)pcb->snd_buf;
}

/* 新连接的初始接收窗口。必须同步更新 rcv_ann_right_edge，否则 tcp_update_rcv_ann_wnd
 * 仍按 SYN-ACK 时的 TCP_WND 计算右边界，向对端通告 512 KiB 窗口而内部只接受 64 KiB，
 * 导致首个突发包被 lwIP 静默丢弃且慢启动内存保护失效。 */
void oryn_tcp_init_rcv_wnd(struct tcp_pcb *pcb, uint32_t wnd)
{
  pcb->rcv_wnd = wnd;
  pcb->rcv_ann_wnd = wnd;
  pcb->rcv_ann_right_edge = pcb->rcv_nxt + wnd;
}

void oryn_tcp_nagle_disable(struct tcp_pcb *pcb)
{
  tcp_nagle_disable(pcb);
}

/* 批量写入收尾：在最后一个待发段补上 PSH 标志并立即触发 tcp_output。 */
void oryn_tcp_flush(struct tcp_pcb *pcb)
{
  if (pcb == NULL) {
    return;
  }
  if (pcb->unsent != NULL) {
#ifdef ORYN_UNSENT_TAIL
    struct tcp_seg *seg = pcb->unsent_tail;
#else
    struct tcp_seg *seg = pcb->unsent;
    while (seg->next != NULL) {
      seg = seg->next;
    }
#endif
    if (seg != NULL && seg->tcphdr != NULL) {
      TCPH_SET_FLAG(seg->tcphdr, TCP_PSH);
    }
  }
  tcp_output(pcb);
}

/*
 * 关闭 TCP 连接：Oryn 为新连接设置了小于 TCP_WND_MAX 的初始接收窗口以节省内存，
 * 若连接未消费完足够流量就关闭，lwIP 的 tcp_close() 会因 `rcv_wnd != TCP_WND_MAX`
 * 误判存在未读应用数据而直接发 RST 并清空待发响应。当 Rust 侧接收缓冲确实已读空且
 * lwIP 无 refused_data 时先恢复 rcv_wnd，使 tcp_close() 走正常 FIN 流程刷完响应。
 */
int8_t oryn_tcp_close(struct tcp_pcb *pcb, int has_unconsumed_rx)
{
  if (pcb == NULL) {
    return ERR_OK;
  }
  if (pcb->state != LISTEN && !has_unconsumed_rx && pcb->refused_data == NULL &&
      pcb->rcv_wnd < TCP_WND_MAX(pcb)) {
    pcb->rcv_wnd = TCP_WND_MAX(pcb);
  }
  return (int8_t)tcp_close(pcb);
}

/*
 * 取出连接的四元组。addr 输出为 16 字节，IPv4 时只用前 4 字节。
 * 返回 4 或 6。
 */
int oryn_tcp_endpoints(const struct tcp_pcb *pcb,
                       uint8_t *local_addr, uint16_t *local_port,
                       uint8_t *remote_addr, uint16_t *remote_port)
{
  *local_port = pcb->local_port;
  *remote_port = pcb->remote_port;
  if (IP_IS_V6_VAL(pcb->local_ip)) {
    memcpy(local_addr, ip_2_ip6(&pcb->local_ip)->addr, 16);
    memcpy(remote_addr, ip_2_ip6(&pcb->remote_ip)->addr, 16);
    return 6;
  }
  memcpy(local_addr, &ip_2_ip4(&pcb->local_ip)->addr, 4);
  memcpy(remote_addr, &ip_2_ip4(&pcb->remote_ip)->addr, 4);
  return 4;
}

uint16_t oryn_pbuf_tot_len(const struct pbuf *p)
{
  return p->tot_len;
}

/* 停止时释放全部连接与监听，使下一个 Engine 从干净状态开始。 */
/* 诊断：统计 lwIP 的 TCP pcb（active / time-wait / listen），out 长度为 3。 */
void oryn_lwip_pcb_counts(uint32_t *out)
{
  struct tcp_pcb *p;
  struct tcp_pcb_listen *l;
  uint32_t n = 0;
  for (p = tcp_active_pcbs; p != NULL; p = p->next) n++;
  out[0] = n;
  n = 0;
  for (p = tcp_tw_pcbs; p != NULL; p = p->next) n++;
  out[1] = n;
  n = 0;
  for (l = tcp_listen_pcbs.listen_pcbs; l != NULL; l = l->next) n++;
  out[2] = n;
}

void oryn_lwip_reset(void)
{
  g_output = NULL;
  g_output_zc = NULL;
  g_zc_tx_enabled = 0;
  g_output_ctx = NULL;
  while (tcp_active_pcbs != NULL) {
    tcp_abort(tcp_active_pcbs);
  }
  while (tcp_tw_pcbs != NULL) {
    tcp_abort(tcp_tw_pcbs);
  }
  while (tcp_listen_pcbs.listen_pcbs != NULL) {
    struct tcp_pcb_listen *l = tcp_listen_pcbs.listen_pcbs;
    tcp_arg((struct tcp_pcb *)l, NULL);
    tcp_close((struct tcp_pcb *)l);
  }
  while (tcp_bound_pcbs != NULL) {
    tcp_abort(tcp_bound_pcbs);
  }
#ifdef ORYN_TCP_PCB_HASH
  memset(g_tcp_hash, 0, sizeof(g_tcp_hash));
#endif
#ifdef ORYN_ACK_STRETCH
  oryn_ack_dirty = 0;
#endif
#ifdef ORYN_ONDEMAND_TIMERS
  extern void oryn_timers_reset(void);
  oryn_timers_reset();
#endif
  oryn_lwip_mem_trim(0);
  g_mem_peak_used = g_mem_used;
  g_mem_peak_mapped = g_mem_mapped;
}
