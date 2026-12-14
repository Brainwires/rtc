// SPDX-License-Identifier: MIT OR Apache-2.0 OR GPL-2.0-only
//
// Copyright (c) The rtci authors.
//
// Linux eBPF XDP (`turn_xdp`) and TC (`turn_tc`) kernel fast-path offload for
// RFC 8656 TURN UDP ChannelData relaying.
//
// License note: Downstream users may use this file under MIT or Apache-2.0.
// The BPF ELF section declares `"Dual MIT/GPL"` because Linux marks
// `bpf_fib_lookup` (used for dynamic L3 route + neighbor MAC resolution) as a
// GPL-only helper in `net/core/filter.c`.
//
// Build:
//   clang -target bpf -O2 -g -Wall -Werror \
//     -I/usr/include/$(uname -m)-linux-gnu \
//     -c turn_offload.c -o turn_offload.o

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>

#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef ETH_P_IP
#define ETH_P_IP 0x0800
#endif

#ifndef BPF_F_PSEUDO_HDR
#define BPF_F_PSEUDO_HDR (1ULL << 4)
#endif

#ifndef BPF_F_MARK_MANGLED_0
#define BPF_F_MARK_MANGLED_0 (1ULL << 5)
#endif

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name
#define TURN_INLINE static __inline __attribute__((always_inline))

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) __builtin_bswap16(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#define bpf_ntohl(x) __builtin_bswap32(x)
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define bpf_htons(x) (x)
#define bpf_ntohs(x) (x)
#define bpf_htonl(x) (x)
#define bpf_ntohl(x) (x)
#else
#error "Unknown byte order"
#endif

/* Linux BPF helpers (uapi/linux/bpf.h); bpf_fib_lookup requires Dual MIT/GPL. */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) =
    (void *)BPF_FUNC_map_lookup_elem;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static long (*bpf_xdp_adjust_head)(struct xdp_md *xdp_md, int delta) =
    (void *)BPF_FUNC_xdp_adjust_head;
static long (*bpf_skb_adjust_room)(struct __sk_buff *skb, __s32 len_diff,
                                   __u32 mode, __u64 flags) =
    (void *)BPF_FUNC_skb_adjust_room;
static long (*bpf_redirect)(__u32 ifindex, __u64 flags) =
    (void *)BPF_FUNC_redirect;
static long (*bpf_fib_lookup)(void *ctx, struct bpf_fib_lookup *params,
                              int plen, __u32 flags) =
    (void *)BPF_FUNC_fib_lookup;
static long (*bpf_l3_csum_replace)(struct __sk_buff *skb, __u32 offset,
                                   __u64 from, __u64 to, __u64 size) =
    (void *)BPF_FUNC_l3_csum_replace;
static long (*bpf_l4_csum_replace)(struct __sk_buff *skb, __u32 offset,
                                   __u64 from, __u64 to, __u64 flags) =
    (void *)BPF_FUNC_l4_csum_replace;
static __s64 (*bpf_csum_diff)(__be32 *from, __u32 from_size, __be32 *to,
                              __u32 to_size, __wsum seed) =
    (void *)BPF_FUNC_csum_diff;

/* Default hash table capacity (overridable via aya EbpfLoader::map_max_entries). */
#define TURN_OFFLOAD_MAX_ENTRIES 65536

/* Value flags */
#define TURN_FLAG_STATIC_L2 (1U << 0)
#define TURN_FLAG_ZERO_UDP_CSUM (1U << 1)

/*
 * ABI structs shared with `rtci-turn-ebpf/src/abi.rs`.
 *
 * Byte order convention:
 * - IPv4 addresses, UDP ports, and `channel_num` are stored in network byte
 *   order (__be32 / __be16) for zero-swap hot-path lookups and rewrites.
 * - `flags`, `out_ifindex`, `expiry_ns`, and all stats counters are stored in
 *   host byte order.
 * - All padding fields are explicit and zero-initialized so `aya::Pod` has
 *   zero uninitialized padding bytes.
 */

struct client_to_peer_key {
    __be32 client_ip;
    __be32 server_ip;
    __be16 client_port;
    __be16 server_port;
    __be16 channel_num;
    __u16 _pad;
};

struct client_to_peer_val {
    __be32 relay_ip;
    __be32 peer_ip;
    __be16 relay_port;
    __be16 peer_port;
    __u16 flags;
    __u16 _pad0;
    __u32 out_ifindex;
    __u32 _pad1;
    __u64 expiry_ns;
    __u8 src_mac[6];
    __u8 dst_mac[6];
    __u8 _pad[4];
};

struct peer_to_client_key {
    __be32 peer_ip;
    __be32 relay_ip;
    __be16 peer_port;
    __be16 relay_port;
};

struct peer_to_client_val {
    __be32 server_ip;
    __be32 client_ip;
    __be16 server_port;
    __be16 client_port;
    __be16 channel_num;
    __u16 flags;
    __u32 out_ifindex;
    __u32 _pad0;
    __u64 expiry_ns;
    __u8 src_mac[6];
    __u8 dst_mac[6];
    __u8 _pad[4];
};

struct offload_stats {
    __u64 c2p_packets;
    __u64 c2p_bytes;
    __u64 p2c_packets;
    __u64 p2c_bytes;
    __u64 pass_control;
    __u64 pass_miss;
    __u64 pass_expired;
    __u64 pass_fib;
    __u64 drop_malformed;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, TURN_OFFLOAD_MAX_ENTRIES);
    __type(key, struct client_to_peer_key);
    __type(value, struct client_to_peer_val);
} CLIENT_TO_PEER SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, TURN_OFFLOAD_MAX_ENTRIES);
    __type(key, struct peer_to_client_key);
    __type(value, struct peer_to_client_val);
} PEER_TO_CLIENT SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct offload_stats);
} OFFLOAD_STATS SEC(".maps");

/* Internal helper structs (keep every helper at <= 4 arguments for BPF ABI). */
struct l2_target {
    __be32 src_ip;
    __be32 dst_ip;
    __be16 sport;
    __be16 dport;
    __u16 tot_len_host;
    __u16 flags;
    __u32 static_ifindex;
    __u8 static_smac[6];
    __u8 static_dmac[6];
};

struct l2_resolved {
    __u32 out_ifindex;
    __u8 smac[6];
    __u8 dmac[6];
};

struct csum_rewrite {
    struct iphdr old_ip;
    struct udphdr old_udp;
    __be32 new_saddr;
    __be32 new_daddr;
    __be16 new_sport;
    __be16 new_dport;
    __be16 new_ip_len;
    __be16 new_udp_len;
    __be16 old_cd0;
    __be16 new_cd0;
    __be16 old_cd1;
    __be16 new_cd1;
    __u16 flags;
};

TURN_INLINE struct offload_stats *get_stats(void)
{
    __u32 idx = 0;
    return bpf_map_lookup_elem(&OFFLOAD_STATS, &idx);
}

/* Fold a 32-bit one's-complement accumulator into a 16-bit checksum. */
TURN_INLINE __u16 csum_fold_16(__u32 csum)
{
    csum = (csum & 0xffffU) + (csum >> 16);
    csum = (csum & 0xffffU) + (csum >> 16);
    return (__u16)~csum;
}

/* Incremental RFC 1624 IPv4 header checksum update via bpf_csum_diff. */
TURN_INLINE __sum16 update_ip_csum(const struct csum_rewrite *rw)
{
    __be32 old_vals[3] = {
        (__be32)rw->old_ip.tot_len,
        rw->old_ip.saddr,
        rw->old_ip.daddr,
    };
    __be32 new_vals[3] = {
        (__be32)rw->new_ip_len,
        rw->new_saddr,
        rw->new_daddr,
    };
    __s64 diff = bpf_csum_diff(old_vals, sizeof(old_vals), new_vals,
                               sizeof(new_vals),
                               ~((__u32)rw->old_ip.check) & 0xffffU);
    if (diff < 0)
        return rw->old_ip.check;
    return csum_fold_16((__u32)diff);
}

/*
 * Incremental RFC 1624 UDP checksum update for XDP.
 *
 * Replaces IPv4 pseudo-header (saddr, daddr, udp_len), UDP header (sport,
 * dport, udp_len), and the 4-byte ChannelData header (removed in C2P or added
 * in P2C). Preserves 0 (no checksum in IPv4) and maps computed 0 to 0xFFFF per
 * RFC 768.
 */
TURN_INLINE __sum16 update_udp_csum(const struct csum_rewrite *rw)
{
    if (rw->old_udp.check == 0 || (rw->flags & TURN_FLAG_ZERO_UDP_CSUM))
        return 0;

    __be32 old_vals[5] = {
        rw->old_ip.saddr,
        rw->old_ip.daddr,
        ((__u32)rw->old_udp.source) | ((__u32)rw->old_udp.dest << 16),
        ((__u32)rw->old_udp.len) | ((__u32)rw->old_udp.len << 16),
        ((__u32)rw->old_cd0) | ((__u32)rw->old_cd1 << 16),
    };
    __be32 new_vals[5] = {
        rw->new_saddr,
        rw->new_daddr,
        ((__u32)rw->new_sport) | ((__u32)rw->new_dport << 16),
        ((__u32)rw->new_udp_len) | ((__u32)rw->new_udp_len << 16),
        ((__u32)rw->new_cd0) | ((__u32)rw->new_cd1 << 16),
    };

    __s64 diff = bpf_csum_diff(old_vals, sizeof(old_vals), new_vals,
                               sizeof(new_vals),
                               ~((__u32)rw->old_udp.check) & 0xffffU);
    if (diff < 0)
        return 0;

    __u16 res = csum_fold_16((__u32)diff);
    return res == 0 ? 0xffffU : res;
}

TURN_INLINE int resolve_l2(void *ctx, __u32 ingress_ifindex,
                           const struct l2_target *t,
                           struct l2_resolved *out)
{
    if ((t->flags & TURN_FLAG_STATIC_L2) && t->static_ifindex != 0) {
        out->out_ifindex = t->static_ifindex;
        __builtin_memcpy(out->smac, t->static_smac, 6);
        __builtin_memcpy(out->dmac, t->static_dmac, 6);
        return 0;
    }

    struct bpf_fib_lookup fib = {};
    fib.family = AF_INET;
    fib.l4_protocol = IPPROTO_UDP;
    fib.sport = t->sport;
    fib.dport = t->dport;
    fib.tot_len = t->tot_len_host;
    fib.ipv4_src = t->src_ip;
    fib.ipv4_dst = t->dst_ip;
    fib.ifindex = ingress_ifindex;

    /*
     * 1. Ingress-perspective FIB lookup (flags = 0): resolves routes across any
     *    egress interface (e.g. multi-NIC client <-> relay forwarding) when
     *    IPv4 forwarding is enabled on the TURN node.
     */
    long rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), 0);
    if (rc == BPF_FIB_LKUP_RET_FWD_DISABLED) {
        /*
         * 2. Egress-perspective fallback (BPF_FIB_LOOKUP_OUTPUT): works even
         *    when net.ipv4.ip_forward=0 for single-NIC hairpin deployments
         *    (or when static_ifindex names the egress interface).
         */
        fib.ifindex = t->static_ifindex != 0 ? t->static_ifindex : ingress_ifindex;
        rc = bpf_fib_lookup(ctx, &fib, sizeof(fib), BPF_FIB_LOOKUP_OUTPUT);
    }
    if (rc == BPF_FIB_LKUP_RET_SUCCESS) {
        out->out_ifindex = fib.ifindex;
        __builtin_memcpy(out->smac, fib.smac, 6);
        __builtin_memcpy(out->dmac, fib.dmac, 6);
        return 0;
    }

    if (t->static_ifindex != 0) {
        out->out_ifindex = t->static_ifindex;
        __builtin_memcpy(out->smac, t->static_smac, 6);
        __builtin_memcpy(out->dmac, t->static_dmac, 6);
        return 0;
    }

    return -1;
}

TURN_INLINE int is_expired(__u64 expiry_ns)
{
    if (expiry_ns == 0)
        return 0;
    return bpf_ktime_get_ns() > expiry_ns;
}

/* =========================================================================
 * XDP program: `turn_xdp`
 * ========================================================================= */

SEC("xdp")
int turn_xdp(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    if (iph->version != 4 || iph->ihl != 5)
        return XDP_PASS;

    /* Pass IPv4 fragments (MF flag or non-zero fragment offset) to user space. */
    if ((iph->frag_off & bpf_htons(0x3FFF)) != 0)
        return XDP_PASS;

    if (iph->protocol != IPPROTO_UDP)
        return XDP_PASS;

    struct udphdr *udph = (void *)(iph + 1);
    if ((void *)(udph + 1) > data_end)
        return XDP_PASS;

    __u16 ip_tot_len = bpf_ntohs(iph->tot_len);
    __u16 udp_len = bpf_ntohs(udph->len);
    if (udp_len < sizeof(struct udphdr) ||
        ip_tot_len < sizeof(struct iphdr) + udp_len)
        return XDP_PASS;

    __u16 payload_len = udp_len - sizeof(struct udphdr);
    __u8 *payload = (__u8 *)(udph + 1);
    struct offload_stats *stats = get_stats();

    int looks_like_stun = 0;

    /* ---------------------------------------------------------------------
     * Path 1: Client -> Peer (ChannelData, first 2 bits == 0b01)
     * --------------------------------------------------------------------- */
    if (payload_len >= 4 && (void *)(payload + 4) <= data_end) {
        __u8 first_byte = payload[0];
        if ((first_byte & 0xC0) == 0x00) {
            looks_like_stun = 1;
        } else if ((first_byte & 0xC0) == 0x40) {
            __be16 cd_w0 = 0;
            __be16 cd_w1 = 0;
            __builtin_memcpy(&cd_w0, payload, 2);
            __builtin_memcpy(&cd_w1, payload + 2, 2);

            struct client_to_peer_key c2p_key = {};
            c2p_key.client_ip = iph->saddr;
            c2p_key.server_ip = iph->daddr;
            c2p_key.client_port = udph->source;
            c2p_key.server_port = udph->dest;
            c2p_key.channel_num = cd_w0;
            c2p_key._pad = 0;

            struct client_to_peer_val *c2p =
                bpf_map_lookup_elem(&CLIENT_TO_PEER, &c2p_key);
            if (c2p != 0) {
                if (is_expired(c2p->expiry_ns)) {
                    if (stats)
                        stats->pass_expired++;
                    return XDP_PASS;
                }

                __u16 chan_len = bpf_ntohs(cd_w1);
                if (udp_len < sizeof(struct udphdr) + 4 + chan_len) {
                    if (stats)
                        stats->drop_malformed++;
                    return XDP_DROP;
                }
                if (udp_len != sizeof(struct udphdr) + 4 + chan_len) {
                    if (stats)
                        stats->pass_control++;
                    return XDP_PASS;
                }

                __u16 new_ip_len_host = ip_tot_len - 4;
                __u16 new_udp_len_host = udp_len - 4;

                struct l2_target target = {};
                target.src_ip = c2p->relay_ip;
                target.dst_ip = c2p->peer_ip;
                target.sport = c2p->relay_port;
                target.dport = c2p->peer_port;
                target.tot_len_host = new_ip_len_host;
                target.flags = c2p->flags;
                target.static_ifindex = c2p->out_ifindex;
                __builtin_memcpy(target.static_smac, c2p->src_mac, 6);
                __builtin_memcpy(target.static_dmac, c2p->dst_mac, 6);

                struct l2_resolved l2 = {};
                if (resolve_l2(ctx, ctx->ingress_ifindex, &target, &l2) < 0) {
                    if (stats)
                        stats->pass_fib++;
                    return XDP_PASS;
                }

                struct csum_rewrite rw = {};
                rw.old_ip = *iph;
                rw.old_udp = *udph;
                rw.new_saddr = c2p->relay_ip;
                rw.new_daddr = c2p->peer_ip;
                rw.new_sport = c2p->relay_port;
                rw.new_dport = c2p->peer_port;
                rw.new_ip_len = bpf_htons(new_ip_len_host);
                rw.new_udp_len = bpf_htons(new_udp_len_host);
                rw.old_cd0 = cd_w0;
                rw.new_cd0 = 0;
                rw.old_cd1 = cd_w1;
                rw.new_cd1 = 0;
                rw.flags = c2p->flags;

                if (bpf_xdp_adjust_head(ctx, 4) != 0)
                    return XDP_PASS;

                data = (void *)(long)ctx->data;
                data_end = (void *)(long)ctx->data_end;

                struct ethhdr *new_eth = data;
                struct iphdr *new_iph = (void *)(new_eth + 1);
                struct udphdr *new_udph = (void *)(new_iph + 1);
                if ((void *)(new_udph + 1) > data_end)
                    return XDP_DROP;

                __sum16 new_ip_check = update_ip_csum(&rw);
                __sum16 new_udp_check = update_udp_csum(&rw);

                __builtin_memcpy(new_eth->h_source, l2.smac, 6);
                __builtin_memcpy(new_eth->h_dest, l2.dmac, 6);
                new_eth->h_proto = bpf_htons(ETH_P_IP);

                struct iphdr out_ip = rw.old_ip;
                out_ip.tot_len = rw.new_ip_len;
                out_ip.saddr = rw.new_saddr;
                out_ip.daddr = rw.new_daddr;
                out_ip.check = new_ip_check;
                *new_iph = out_ip;

                struct udphdr out_udp = rw.old_udp;
                out_udp.source = rw.new_sport;
                out_udp.dest = rw.new_dport;
                out_udp.len = rw.new_udp_len;
                out_udp.check = new_udp_check;
                *new_udph = out_udp;

                if (stats) {
                    stats->c2p_packets++;
                    stats->c2p_bytes += chan_len;
                }

                if (l2.out_ifindex == ctx->ingress_ifindex)
                    return XDP_TX;
                return bpf_redirect(l2.out_ifindex, 0);
            }
        }
    }

    /* ---------------------------------------------------------------------
     * Path 2: Peer -> Client (prepend 4-byte ChannelData header)
     * --------------------------------------------------------------------- */
    struct peer_to_client_key p2c_key = {};
    p2c_key.peer_ip = iph->saddr;
    p2c_key.relay_ip = iph->daddr;
    p2c_key.peer_port = udph->source;
    p2c_key.relay_port = udph->dest;

    struct peer_to_client_val *p2c =
        bpf_map_lookup_elem(&PEER_TO_CLIENT, &p2c_key);
    if (p2c != 0) {
        if (is_expired(p2c->expiry_ns)) {
            if (stats)
                stats->pass_expired++;
            return XDP_PASS;
        }

        if (ip_tot_len > 65535 - 4 || udp_len > 65535 - 4) {
            if (stats)
                stats->pass_control++;
            return XDP_PASS;
        }

        __u16 new_ip_len_host = ip_tot_len + 4;
        __u16 new_udp_len_host = udp_len + 4;

        struct l2_target target = {};
        target.src_ip = p2c->server_ip;
        target.dst_ip = p2c->client_ip;
        target.sport = p2c->server_port;
        target.dport = p2c->client_port;
        target.tot_len_host = new_ip_len_host;
        target.flags = p2c->flags;
        target.static_ifindex = p2c->out_ifindex;
        __builtin_memcpy(target.static_smac, p2c->src_mac, 6);
        __builtin_memcpy(target.static_dmac, p2c->dst_mac, 6);

        struct l2_resolved l2 = {};
        if (resolve_l2(ctx, ctx->ingress_ifindex, &target, &l2) < 0) {
            if (stats)
                stats->pass_fib++;
            return XDP_PASS;
        }

        struct csum_rewrite rw = {};
        rw.old_ip = *iph;
        rw.old_udp = *udph;
        rw.new_saddr = p2c->server_ip;
        rw.new_daddr = p2c->client_ip;
        rw.new_sport = p2c->server_port;
        rw.new_dport = p2c->client_port;
        rw.new_ip_len = bpf_htons(new_ip_len_host);
        rw.new_udp_len = bpf_htons(new_udp_len_host);
        rw.old_cd0 = 0;
        rw.new_cd0 = p2c->channel_num;
        rw.old_cd1 = 0;
        rw.new_cd1 = bpf_htons(payload_len);
        rw.flags = p2c->flags;

        if (bpf_xdp_adjust_head(ctx, -4) != 0)
            return XDP_PASS;

        data = (void *)(long)ctx->data;
        data_end = (void *)(long)ctx->data_end;

        struct ethhdr *new_eth = data;
        struct iphdr *new_iph = (void *)(new_eth + 1);
        struct udphdr *new_udph = (void *)(new_iph + 1);
        __u8 *new_cd = (void *)(new_udph + 1);
        if ((void *)(new_cd + 4) > data_end)
            return XDP_DROP;

        __sum16 new_ip_check = update_ip_csum(&rw);
        __sum16 new_udp_check = update_udp_csum(&rw);

        __builtin_memcpy(new_eth->h_source, l2.smac, 6);
        __builtin_memcpy(new_eth->h_dest, l2.dmac, 6);
        new_eth->h_proto = bpf_htons(ETH_P_IP);

        struct iphdr out_ip = rw.old_ip;
        out_ip.tot_len = rw.new_ip_len;
        out_ip.saddr = rw.new_saddr;
        out_ip.daddr = rw.new_daddr;
        out_ip.check = new_ip_check;
        *new_iph = out_ip;

        struct udphdr out_udp = rw.old_udp;
        out_udp.source = rw.new_sport;
        out_udp.dest = rw.new_dport;
        out_udp.len = rw.new_udp_len;
        out_udp.check = new_udp_check;
        *new_udph = out_udp;

        __builtin_memcpy(new_cd, &rw.new_cd0, 2);
        __builtin_memcpy(new_cd + 2, &rw.new_cd1, 2);

        if (stats) {
            stats->p2c_packets++;
            stats->p2c_bytes += payload_len;
        }

        if (l2.out_ifindex == ctx->ingress_ifindex)
            return XDP_TX;
        return bpf_redirect(l2.out_ifindex, 0);
    }

    if (stats) {
        if (looks_like_stun)
            stats->pass_control++;
        else
            stats->pass_miss++;
    }
    return XDP_PASS;
}

/* =========================================================================
 * TC ingress classifier program: `turn_tc`
 * ========================================================================= */

#define IP_CSUM_OFF                                                            \
    (sizeof(struct ethhdr) + __builtin_offsetof(struct iphdr, check))
#define UDP_CSUM_OFF                                                           \
    (sizeof(struct ethhdr) + sizeof(struct iphdr) +                            \
     __builtin_offsetof(struct udphdr, check))

TURN_INLINE void tc_update_csums(struct __sk_buff *skb,
                                 const struct csum_rewrite *rw)
{
    bpf_l3_csum_replace(skb, IP_CSUM_OFF, rw->old_ip.tot_len, rw->new_ip_len,
                        sizeof(__u16));
    bpf_l3_csum_replace(skb, IP_CSUM_OFF, rw->old_ip.saddr, rw->new_saddr,
                        sizeof(__u32));
    bpf_l3_csum_replace(skb, IP_CSUM_OFF, rw->old_ip.daddr, rw->new_daddr,
                        sizeof(__u32));

    if (rw->old_udp.check != 0 && !(rw->flags & TURN_FLAG_ZERO_UDP_CSUM)) {
        bpf_l4_csum_replace(skb, UDP_CSUM_OFF, rw->old_ip.saddr, rw->new_saddr,
                            BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 |
                                sizeof(__u32));
        bpf_l4_csum_replace(skb, UDP_CSUM_OFF, rw->old_ip.daddr, rw->new_daddr,
                            BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 |
                                sizeof(__u32));
        bpf_l4_csum_replace(skb, UDP_CSUM_OFF, rw->old_udp.source,
                            rw->new_sport,
                            BPF_F_MARK_MANGLED_0 | sizeof(__u16));
        bpf_l4_csum_replace(skb, UDP_CSUM_OFF, rw->old_udp.dest, rw->new_dport,
                            BPF_F_MARK_MANGLED_0 | sizeof(__u16));
        bpf_l4_csum_replace(skb, UDP_CSUM_OFF, rw->old_udp.len, rw->new_udp_len,
                            BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0 |
                                sizeof(__u16));
        bpf_l4_csum_replace(skb, UDP_CSUM_OFF, rw->old_udp.len, rw->new_udp_len,
                            BPF_F_MARK_MANGLED_0 | sizeof(__u16));
        bpf_l4_csum_replace(skb, UDP_CSUM_OFF, rw->old_cd0, rw->new_cd0,
                            BPF_F_MARK_MANGLED_0 | sizeof(__u16));
        bpf_l4_csum_replace(skb, UDP_CSUM_OFF, rw->old_cd1, rw->new_cd1,
                            BPF_F_MARK_MANGLED_0 | sizeof(__u16));
    }
}

SEC("classifier")
int turn_tc(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return TC_ACT_OK;

    if (iph->version != 4 || iph->ihl != 5)
        return TC_ACT_OK;

    if ((iph->frag_off & bpf_htons(0x3FFF)) != 0)
        return TC_ACT_OK;

    if (iph->protocol != IPPROTO_UDP)
        return TC_ACT_OK;

    struct udphdr *udph = (void *)(iph + 1);
    if ((void *)(udph + 1) > data_end)
        return TC_ACT_OK;

    __u16 ip_tot_len = bpf_ntohs(iph->tot_len);
    __u16 udp_len = bpf_ntohs(udph->len);
    if (udp_len < sizeof(struct udphdr) ||
        ip_tot_len < sizeof(struct iphdr) + udp_len)
        return TC_ACT_OK;

    __u16 payload_len = udp_len - sizeof(struct udphdr);
    __u8 *payload = (__u8 *)(udph + 1);
    struct offload_stats *stats = get_stats();

    int looks_like_stun = 0;

    /* ---------------------------------------------------------------------
     * Path 1: Client -> Peer (strip 4-byte ChannelData header)
     * --------------------------------------------------------------------- */
    if (payload_len >= 4 && (void *)(payload + 4) <= data_end) {
        __u8 first_byte = payload[0];
        if ((first_byte & 0xC0) == 0x00) {
            looks_like_stun = 1;
        } else if ((first_byte & 0xC0) == 0x40) {
            __be16 cd_w0 = 0;
            __be16 cd_w1 = 0;
            __builtin_memcpy(&cd_w0, payload, 2);
            __builtin_memcpy(&cd_w1, payload + 2, 2);

            struct client_to_peer_key c2p_key = {};
            c2p_key.client_ip = iph->saddr;
            c2p_key.server_ip = iph->daddr;
            c2p_key.client_port = udph->source;
            c2p_key.server_port = udph->dest;
            c2p_key.channel_num = cd_w0;
            c2p_key._pad = 0;

            struct client_to_peer_val *c2p =
                bpf_map_lookup_elem(&CLIENT_TO_PEER, &c2p_key);
            if (c2p != 0) {
                if (is_expired(c2p->expiry_ns)) {
                    if (stats)
                        stats->pass_expired++;
                    return TC_ACT_OK;
                }

                __u16 chan_len = bpf_ntohs(cd_w1);
                if (udp_len < sizeof(struct udphdr) + 4 + chan_len) {
                    if (stats)
                        stats->drop_malformed++;
                    return TC_ACT_SHOT;
                }
                if (udp_len != sizeof(struct udphdr) + 4 + chan_len) {
                    if (stats)
                        stats->pass_control++;
                    return TC_ACT_OK;
                }

                __u16 new_ip_len_host = ip_tot_len - 4;
                __u16 new_udp_len_host = udp_len - 4;

                struct l2_target target = {};
                target.src_ip = c2p->relay_ip;
                target.dst_ip = c2p->peer_ip;
                target.sport = c2p->relay_port;
                target.dport = c2p->peer_port;
                target.tot_len_host = new_ip_len_host;
                target.flags = c2p->flags;
                target.static_ifindex = c2p->out_ifindex;
                __builtin_memcpy(target.static_smac, c2p->src_mac, 6);
                __builtin_memcpy(target.static_dmac, c2p->dst_mac, 6);

                struct l2_resolved l2 = {};
                if (resolve_l2(skb, skb->ifindex, &target, &l2) < 0) {
                    if (stats)
                        stats->pass_fib++;
                    return TC_ACT_OK;
                }

                struct csum_rewrite rw = {};
                rw.old_ip = *iph;
                rw.old_udp = *udph;
                rw.new_saddr = c2p->relay_ip;
                rw.new_daddr = c2p->peer_ip;
                rw.new_sport = c2p->relay_port;
                rw.new_dport = c2p->peer_port;
                rw.new_ip_len = bpf_htons(new_ip_len_host);
                rw.new_udp_len = bpf_htons(new_udp_len_host);
                rw.old_cd0 = cd_w0;
                rw.new_cd0 = 0;
                rw.old_cd1 = cd_w1;
                rw.new_cd1 = 0;
                rw.flags = c2p->flags;

                if (bpf_skb_adjust_room(skb, -4, BPF_ADJ_ROOM_MAC,
                                        BPF_F_ADJ_ROOM_FIXED_GSO) != 0)
                    return TC_ACT_OK;

                data = (void *)(long)skb->data;
                data_end = (void *)(long)skb->data_end;

                struct ethhdr *new_eth = data;
                struct iphdr *new_iph = (void *)(new_eth + 1);
                struct udphdr *new_udph = (void *)(new_iph + 1);
                if ((void *)(new_udph + 1) > data_end)
                    return TC_ACT_SHOT;

                __builtin_memcpy(new_eth->h_source, l2.smac, 6);
                __builtin_memcpy(new_eth->h_dest, l2.dmac, 6);
                new_eth->h_proto = bpf_htons(ETH_P_IP);

                struct iphdr out_ip = rw.old_ip;
                out_ip.tot_len = rw.new_ip_len;
                out_ip.saddr = rw.new_saddr;
                out_ip.daddr = rw.new_daddr;
                *new_iph = out_ip;

                struct udphdr out_udp = rw.old_udp;
                out_udp.source = rw.new_sport;
                out_udp.dest = rw.new_dport;
                out_udp.len = rw.new_udp_len;
                if (rw.flags & TURN_FLAG_ZERO_UDP_CSUM)
                    out_udp.check = 0;
                *new_udph = out_udp;

                tc_update_csums(skb, &rw);

                if (stats) {
                    stats->c2p_packets++;
                    stats->c2p_bytes += chan_len;
                }

                return bpf_redirect(l2.out_ifindex, 0);
            }
        }
    }

    /* ---------------------------------------------------------------------
     * Path 2: Peer -> Client (prepend 4-byte ChannelData header)
     * --------------------------------------------------------------------- */
    struct peer_to_client_key p2c_key = {};
    p2c_key.peer_ip = iph->saddr;
    p2c_key.relay_ip = iph->daddr;
    p2c_key.peer_port = udph->source;
    p2c_key.relay_port = udph->dest;

    struct peer_to_client_val *p2c =
        bpf_map_lookup_elem(&PEER_TO_CLIENT, &p2c_key);
    if (p2c != 0) {
        if (is_expired(p2c->expiry_ns)) {
            if (stats)
                stats->pass_expired++;
            return TC_ACT_OK;
        }

        if (ip_tot_len > 65535 - 4 || udp_len > 65535 - 4) {
            if (stats)
                stats->pass_control++;
            return TC_ACT_OK;
        }

        __u16 new_ip_len_host = ip_tot_len + 4;
        __u16 new_udp_len_host = udp_len + 4;

        struct l2_target target = {};
        target.src_ip = p2c->server_ip;
        target.dst_ip = p2c->client_ip;
        target.sport = p2c->server_port;
        target.dport = p2c->client_port;
        target.tot_len_host = new_ip_len_host;
        target.flags = p2c->flags;
        target.static_ifindex = p2c->out_ifindex;
        __builtin_memcpy(target.static_smac, p2c->src_mac, 6);
        __builtin_memcpy(target.static_dmac, p2c->dst_mac, 6);

        struct l2_resolved l2 = {};
        if (resolve_l2(skb, skb->ifindex, &target, &l2) < 0) {
            if (stats)
                stats->pass_fib++;
            return TC_ACT_OK;
        }

        struct csum_rewrite rw = {};
        rw.old_ip = *iph;
        rw.old_udp = *udph;
        rw.new_saddr = p2c->server_ip;
        rw.new_daddr = p2c->client_ip;
        rw.new_sport = p2c->server_port;
        rw.new_dport = p2c->client_port;
        rw.new_ip_len = bpf_htons(new_ip_len_host);
        rw.new_udp_len = bpf_htons(new_udp_len_host);
        rw.old_cd0 = 0;
        rw.new_cd0 = p2c->channel_num;
        rw.old_cd1 = 0;
        rw.new_cd1 = bpf_htons(payload_len);
        rw.flags = p2c->flags;

        if (bpf_skb_adjust_room(skb, 4, BPF_ADJ_ROOM_MAC,
                                BPF_F_ADJ_ROOM_FIXED_GSO) != 0)
            return TC_ACT_OK;

        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;

        struct ethhdr *new_eth = data;
        struct iphdr *new_iph = (void *)(new_eth + 1);
        struct udphdr *new_udph = (void *)(new_iph + 1);
        __u8 *new_cd = (void *)(new_udph + 1);
        if ((void *)(new_cd + 4) > data_end)
            return TC_ACT_SHOT;

        __builtin_memcpy(new_eth->h_source, l2.smac, 6);
        __builtin_memcpy(new_eth->h_dest, l2.dmac, 6);
        new_eth->h_proto = bpf_htons(ETH_P_IP);

        struct iphdr out_ip = rw.old_ip;
        out_ip.tot_len = rw.new_ip_len;
        out_ip.saddr = rw.new_saddr;
        out_ip.daddr = rw.new_daddr;
        *new_iph = out_ip;

        struct udphdr out_udp = rw.old_udp;
        out_udp.source = rw.new_sport;
        out_udp.dest = rw.new_dport;
        out_udp.len = rw.new_udp_len;
        if (rw.flags & TURN_FLAG_ZERO_UDP_CSUM)
            out_udp.check = 0;
        *new_udph = out_udp;

        __builtin_memcpy(new_cd, &rw.new_cd0, 2);
        __builtin_memcpy(new_cd + 2, &rw.new_cd1, 2);

        tc_update_csums(skb, &rw);

        if (stats) {
            stats->p2c_packets++;
            stats->p2c_bytes += payload_len;
        }

        return bpf_redirect(l2.out_ifindex, 0);
    }

    if (stats) {
        if (looks_like_stun)
            stats->pass_control++;
        else
            stats->pass_miss++;
    }
    return TC_ACT_OK;
}

char _license[] SEC("license") = "Dual MIT/GPL";
