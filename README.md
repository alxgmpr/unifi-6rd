# unifi-6rd

IPv6 over 6rd (RFC 5969) for UniFi gateways, whose firmware has no 6rd option.

**Status: research. Nothing to install yet.** The approach works end to end for
small traffic, but bulk IPv6 over the tunnel stalls on the one gateway tested.
See [Findings](#findings).

## Why

Some ISPs (CenturyLink / Quantum Fiber / Lumen in the US) deliver IPv6 only
over 6rd. On at least one Quantum Fiber line, the 6rd IPv6 path to major CDNs
measured about 9 ms against about 40 ms for IPv4 to the same CDN site. The IPv4
traffic takes a detour inside the ISP that the IPv6 traffic does not.

## Goals

- **Small enough to audit.** Whatever runs on the gateway is one short shell
  script plus one systemd unit, readable in a few minutes.
- **Least privilege.** Run as an unprivileged user with only `CAP_NET_ADMIN`
  if the gateway allows it, not as a full root daemon.
- **Controlled from the UniFi app.** The on/off switch is the WAN's own
  *IPv6 Connection* setting, so it can be reverted from a phone.
- **Native LAN IPv6.** The 6rd prefix is handed to UniFi as if it came from
  DHCPv6-PD, so LAN networks use the stock *Prefix Delegation* setting and
  UniFi does the RAs, the DHCPv6 and the zone sets itself.
- **Fail closed.** If a check fails (firewall shim missing, prefix not
  accepted, no connectivity), the tunnel comes down and IPv4 carries on alone.
- **Survives firmware updates,** and turns itself off if one changes the
  behaviour it depends on.

## How it would work

1. Read the WAN's IPv6 mode from UniFi's own config
   (`/data/udapi-config/ubios-udapi-server/ubios-udapi-server.state`).
2. Derive the delegated prefix from the WAN IPv4 address and the ISP's 6rd
   parameters (CenturyLink: prefix `2602::/24`, IPv4 mask length 0, border
   relay `205.171.2.64`).
3. Create a `sit` device in 6rd mode, add an IPv6 default route through the
   border relay, and clamp the TCP MSS.
4. Add firewall rules so traffic arriving on the tunnel goes through UniFi's
   WAN chains, with a trailing `DROP`. UniFi assigns zones by input interface
   (`-i eth4`), so a new interface would otherwise bypass the zone firewall,
   and the FORWARD/INPUT policies are `ACCEPT`.
5. Report the prefix to UniFi through its own DHCPv6 client hook, exactly as
   `odhcp6c` would.

## Findings

Tested on a UCG-Fiber, UniFi OS 6.1.11 (Debian 13, kernel 5.4, ipq9574).

| | Result |
|---|---|
| Native DHCPv6 / RA from the ISP | None. Router solicitations and DHCPv6 solicits go unanswered. |
| 6rd relay reachability | 7–8 ms. |
| Firmware support | `ubios-udapi-server` supports GRE, VTI and ip6tnl tunnels, not sit/6rd. The kernel has `sit.ko` with `CONFIG_IPV6_SIT_6RD=y`. |
| Persistence | The root overlay's upper layer (`/mnt/.rwfs/data`) survives firmware updates, so a unit in `/etc/systemd/system` plus files in `/data` persist. |
| Prefix injection | **Works.** Run `/usr/share/ubios-udapi-server/ubios-odhcp6c-script <wan-if> updated` with every odhcp6c variable set (`PREFIXES`, `ADDRESSES`, `RA_MTU`, `AFTR`, `RDNSS`, `DOMAINS`, `SNTP_IP`, `SNTP_FQDN`, `RA_ADDRESSES`, `RA_ROUTES`, `RA_HOPLIMIT`, `SERVER`, `CER`, `PASSTHRU`; empty if unused). udapi rejects the update if a key is missing. With state `bound` it assigned the WAN address but did not distribute the prefix; `updated` did both. A PD-enabled LAN then got a /64, RAs went out, and clients configured SLAAC addresses. |
| Latency over 6rd | 9–13 ms to Cloudflare, Quad9 and Fastly, vs 39–43 ms over IPv4. |
| **Bulk IPv6 traffic** | **Broken.** TCP downloads stall after roughly 25 KB on every CDN tried, reproducible from the gateway itself with no LAN involved. Some packets are handed to IPv6 **with the outer IPv4 header still attached**, and that header has been edited the way a router edits a forwarded IPv6 packet: byte 0 becomes `0x60`, the flow-label bits come from the inner header, and bytes 6–7 carry the inner next-header/hop limit minus one. IPv6 then drops them as truncated (`Ip6InTruncatedPkts`) or malformed (`Ip6InHdrErrors`), anywhere from about 30% to 75% of received packets. The wire is clean: outer and inner lengths agree on every packet captured on the WAN. Ruled out: ECM/SFE acceleration (stopped before the tunnel's first packet, every packet then traverses iptables, still corrupted), GRO on the tunnel, the WAN VLAN device and `switch0`, tunnel MTU 1480/1420, and 6rd mode itself (a plain point-to-point 6in4 `sit` to the relay corrupts the same way). While accelerated, inbound protocol 41 bypasses tcpdump and iptables entirely and SFE counts `NOT_SUPPORT_6RD` exceptions. The kernel has no ftrace/kprobes, so the exact function is unconfirmed; the corruption is somewhere in this vendor kernel's IPv6-in-IPv4 receive path. |
| **UniFi firewall bug** | Setting a LAN's IPv6 to **Prefix Delegation** is enough, with no prefix present and nothing injected. Firewall policies that match that network as a *network object* with IP version *Both* are rendered into the **IPv4** table using the network's IPv6-only set (`ALL_NETv6_<bridge>`), which is empty for IPv4. *Match opposite* ("not network X") rules then match everyone, and positive matches match no one. A common setup, "block everyone except network X from the gateway's web UI / SSH", locks every LAN out of the gateway. A static IPv6 subnet on the same LAN does not trigger it. Recovery: an SSH local port forward to `127.0.0.1:443` on the gateway (the connection originates on the gateway, so the policy doesn't apply). Workaround: express such policies with IP-address sources, or split them into IPv4-only and IPv6-only policies. |
| Upstream native IPv6 elsewhere | A T-Mobile 5G gateway on a secondary WAN gives a /64 by RA plus an IA_NA address but **no prefix delegation**. The full environment odhcp6c passes to the hook also includes `RA_REACHABLE`, `RA_RETRANSMIT`, `RA_DOMAINS` and `RA_DNS`. |
| Zone sets | `UBIOS6LAN_subnets` stayed empty after the injected PD. Unsolicited inbound was still dropped (it falls through to WAN→WAN, which drops new connections). With more than one IPv6 LAN, inter-VLAN IPv6 would likely be classed as LAN→WAN and allowed. |

## Open questions

- Which function in the receive path applies IPv6 forwarding edits at the
  outer header offset. Needs a kernel with tracing, or reading the vendor
  kernel source (Ubiquiti publishes GPL tarballs).
- Whether a different decapsulation path avoids it: a tc/eBPF ingress program
  on the WAN (`CONFIG_BPF_SYSCALL=y`), or a small userspace forwarder
  (raw protocol-41 socket to a TUN device). Both trade the "dead simple" goal
  for working bulk traffic.
- Whether `CAP_NET_ADMIN` alone is enough to call the udapi hook, or the
  socket needs root.

## License

MIT
