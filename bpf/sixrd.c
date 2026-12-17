// SPDX-License-Identifier: MIT
//
// 6rd (RFC 5969) encapsulation and decapsulation as two tc actions.
//
// Replaces the kernel's sit driver, which mishandles the doubled tunnel
// header described at sixrd_decap. Experimental: bulk TCP still stalls (see
// README). No maps and no state: everything is derived from the packet and
// the constants below.
//
//   ingress: IPv4 proto 41 from the border relay -> strip the IPv4 header,
//            re-inject as IPv6 on the same interface.
//   egress:  IPv6 from inside the 6rd prefix     -> prepend an IPv4 header
//            addressed to the border relay.
//
// The tc u32 classifier in front of each action does the cheap matching
// (protocol, relay address, prefix); the checks here repeat what matters for
// safety so the program is correct on its own.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// ISP parameters. Defaults are CenturyLink / Quantum Fiber / Lumen.
#ifndef SIXRD_RELAY
#define SIXRD_RELAY 0xCDAB0240 /* 205.171.2.64 */
#endif
// The 6rd prefix: its top SIXRD_PREFIX_LEN bits, as a 32-bit value. The
// length must be a multiple of 8 and at most 32, and the full IPv4 address
// is embedded right after it (IPv4MaskLen 0).
#ifndef SIXRD_PREFIX
#define SIXRD_PREFIX 0x26020000 /* 2602::/24 */
#endif
#ifndef SIXRD_PREFIX_LEN
#define SIXRD_PREFIX_LEN 24
#endif
#define PREFIX_MASK ((__u32)(~0ULL << (32 - SIXRD_PREFIX_LEN)))

#define IP_OFF (sizeof(struct ethhdr))

static __always_inline int in_prefix(const struct in6_addr *a)
{
	return (bpf_ntohl(a->s6_addr32[0]) & PREFIX_MASK) == SIXRD_PREFIX;
}

static __always_inline __u32 embedded_v4(const struct in6_addr *a)
{
	__u32 v;
	__builtin_memcpy(&v, a->s6_addr + SIXRD_PREFIX_LEN / 8, 4);
	return v; /* network byte order */
}

// Some relays (seen on CenturyLink's 205.171.2.64) send a share of packets
// with a second, damaged copy of the IPv4 tunnel header between the outer
// header and the IPv6 packet: same addresses and protocol 41, first bytes
// overwritten. Such packets are recognised by that copy and stripped of 40
// bytes instead of 20.
SEC("ingress")
int sixrd_decap(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct iphdr *ip = data + IP_OFF;
	struct iphdr *dup = data + IP_OFF + sizeof(*ip);
	struct ipv6hdr *ip6;
	int hdrlen = sizeof(struct iphdr);

	if ((void *)(dup + 1) > end)
		return TC_ACT_OK;
	if (eth->h_proto != bpf_htons(ETH_P_IP) || ip->version != 4 || ip->ihl != 5 ||
	    ip->protocol != IPPROTO_IPV6 || ip->saddr != bpf_htonl(SIXRD_RELAY))
		return TC_ACT_OK;
	// Fragments go to the stack (and are dropped there): the relay only
	// fragments packets larger than the tunnel MTU, which TCP never sends.
	if (ip->frag_off & bpf_htons(0x3fff))
		return TC_ACT_OK;

	if (dup->protocol == IPPROTO_IPV6 && dup->saddr == ip->saddr && dup->daddr == ip->daddr)
		hdrlen += sizeof(struct iphdr);

	ip6 = data + IP_OFF + hdrlen;
	if ((void *)(ip6 + 1) > end)
		return TC_ACT_SHOT;
	// RFC 5969 section 12: the inner destination must be ours, i.e. inside
	// the 6rd prefix and embedding the outer destination address.
	if (ip6->version != 6 || !in_prefix(&ip6->daddr) ||
	    embedded_v4(&ip6->daddr) != ip->daddr)
		return TC_ACT_SHOT;

	// Drop the tunnel header(s) that sit right after the MAC header.
	// FIXED_GSO keeps gso_size as is for packets the NIC aggregated.
	if (bpf_skb_adjust_room(skb, -hdrlen, BPF_ADJ_ROOM_MAC, BPF_F_ADJ_ROOM_FIXED_GSO))
		return TC_ACT_SHOT;

	data = (void *)(long)skb->data;
	end = (void *)(long)skb->data_end;
	eth = data;
	if ((void *)(eth + 1) > end)
		return TC_ACT_SHOT;
	eth->h_proto = bpf_htons(ETH_P_IPV6);

	// Re-inject on the same interface so the stack parses it as IPv6 and the
	// firewall sees it arrive on the WAN like any native IPv6 packet.
	return bpf_redirect(skb->ifindex, BPF_F_INGRESS);
}

SEC("egress")
int sixrd_encap(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct ipv6hdr *ip6 = data + IP_OFF;

	if ((void *)(ip6 + 1) > end)
		return TC_ACT_OK;
	if (eth->h_proto != bpf_htons(ETH_P_IPV6) || ip6->version != 6 ||
	    !in_prefix(&ip6->saddr))
		return TC_ACT_OK;

	// The outer source is the IPv4 address embedded in the inner source.
	__u32 saddr = embedded_v4(&ip6->saddr);
	__u32 payload = skb->len - IP_OFF;

	if (bpf_skb_adjust_room(skb, sizeof(struct iphdr), BPF_ADJ_ROOM_MAC,
				BPF_F_ADJ_ROOM_ENCAP_L3_IPV4))
		return TC_ACT_SHOT;

	struct iphdr ip = {
		.version = 4,
		.ihl = 5,
		.ttl = 64,
		// DF, as the sit driver sets it: with DF clear and a constant ID of
		// 0, every packet looks like a fragment of the same datagram.
		.frag_off = bpf_htons(0x4000),
		// A distinct ID per packet, as the kernel's own tunnels use: upstream
		// gear can drop runs of packets that share one.
		.id = (__u16)bpf_get_prandom_u32(),
		.protocol = IPPROTO_IPV6,
		.tot_len = bpf_htons(payload + sizeof(struct iphdr)),
		.saddr = saddr,
		.daddr = bpf_htonl(SIXRD_RELAY),
	};
	__u32 sum = bpf_csum_diff(0, 0, (__be32 *)&ip, sizeof(ip), 0);
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	ip.check = ~sum;

	if (bpf_skb_store_bytes(skb, IP_OFF, &ip, sizeof(ip), 0))
		return TC_ACT_SHOT;
	__be16 proto = bpf_htons(ETH_P_IP);
	if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &proto,
				sizeof(proto), 0))
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

char _license[] SEC("license") = "Dual MIT/GPL";
