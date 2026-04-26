#include "inject_eh.h"
// clang-format off
#include <linux/bpf.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/icmpv6.h>
#include <linux/ipv6.h>
#include <linux/if_ether.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <linux/bpf.h>
#include <netinet/in.h>
#include <string.h>
// clang-format on

#define ETH_P_IPV6 0x86DD
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2

struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct eh_t);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} MAP_NAME SEC(".maps");

#define ensure(ptr, proto)                                                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        if (data + sizeof(struct proto) > data_end)                                                                    \
        {                                                                                                              \
            return TC_ACT_SHOT;                                                                                        \
        }                                                                                                              \
        ptr = data;                                                                                                    \
    } while (0)

SEC("classifier")
int tc_egress(struct __sk_buff *skb)
{
    /* data pointer */
    void *data = (void *)(long)skb->data, *data_end = (void *)(long)skb->data_end;
    __u32 off = 0, idx = 0, off_last_nxt, bytes_len;
    __u8 ip6nxt;
    struct ethhdr *eth;
    struct ipv6hdr *ip6;
    struct eh_t *eh;

    /* is ipv6? */
    ensure(eth, ethhdr);
    if (bpf_ntohs(eth->h_proto) != ETH_P_IPV6)
        return TC_ACT_OK;

    data += sizeof(struct ethhdr);
    off += sizeof(struct ethhdr);

    /* has ipv6? */
    ensure(ip6, ipv6hdr);
    data += sizeof(struct ipv6hdr);
    off += sizeof(struct ipv6hdr);

    /* inject eh */
    eh = bpf_map_lookup_elem(&eh_map, &idx);
    if (!eh)
        return TC_ACT_OK;
    off_last_nxt = eh->off_last_nxt;

    bytes_len = eh->len;
    if (bytes_len < 8 || bytes_len > MAX_BYTES)
    {
        return TC_ACT_OK;
    }

    ip6nxt = ip6->nexthdr;
    ip6->nexthdr = eh->ip6nxt;
    ip6->payload_len = bpf_htons(bpf_ntohs(ip6->payload_len) + eh->len);

    if (bpf_skb_adjust_room(skb, bytes_len, BPF_ADJ_ROOM_NET, 0))
        return TC_ACT_SHOT;

    if (bpf_skb_store_bytes(skb, off, eh->bytes, bytes_len, 0))
        return TC_ACT_SHOT;

    if (off_last_nxt < MAX_BYTES && bpf_skb_store_bytes(skb, off + off_last_nxt, &ip6nxt, sizeof(ip6nxt), 0))
        return TC_ACT_SHOT;

    return TC_ACT_OK;
}

char __license[] SEC("license") = "GPL";