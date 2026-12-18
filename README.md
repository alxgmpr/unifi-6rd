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
| **Bulk IPv6 traffic** | **Broken, cause narrowed.** (1) Inbound: on `eth4`, ahead of any software decapsulation, about 60–80% of packets from the relay carry a **second IPv4 header** between the outer header and the IPv6 packet. It has the same addresses and protocol 41, but its first 8 bytes are overwritten with IPv6-header bytes. `sit` strips one header and hands the rest to IPv6, which is the "edited outer header" that IPv6 drops as truncated or malformed. Whether the relay or the gateway's switch/NSS path inserts it is not yet known. The eBPF decap in `bpf/` recognises the copy and strips 40 bytes; with that change, every re-injected packet has a valid TCP checksum and IPv6 drops none. (2) After that fix, bulk TCP still stalls in **both** directions after a burst of about 20–30 packets: downloads stop because the server never gets our ACKs, and uploads stop because our data is never acknowledged. Encapsulated packets leave `eth4` well formed (IPv4 checksum, length and DF all checked). Paced ping over 6rd loses 0% at 1,000 pps but 25% at 2,000 pps (1,248-byte packets), while IPv4 to the same target loses 0%. Ruled out for (2): TX checksum offload on `eth4` and `switch0`, ECM acceleration, IPv4 ID/DF, and route MTU 1480. Still open: whether the outbound loss is a policer at the relay or in the gateway's hardware egress path. |
| **Relay hairpin test** | Sent 6rd packets to the relay addressed to our own 6rd address, so it would send them back. Each flow gets back only its first ~31 packets, at any rate from 500 to 10,000 packets/s and with ECM acceleration on, delayed or stopped. The relay also sends ICMPv6 Redirects for this traffic, so it handles hairpinned traffic on a special path and the test says nothing about loss on normal traffic. One result does carry over: the doubled tunnel header appeared only on packets that came back fast (from ~5,000 packets/s, or back-to-back bursts), part-way into a flow, with the payload intact. |
| **Outside test server** | A cloud server reached directly over protocol 41, with no relay in the path, settles it. **Outbound:** each inner flow (same inner addresses and ports) gets ~31–58 packets through, then nothing, at any rate from 500 to 10,000 packets/s. A new inner UDP port on every packet loses 0%, and plain UDP at the same rate loses 0%. Varying the inner flow label or hop limit does not help. The gateway's WAN switch port (RTL8372 port 0) transmits every packet, so they are lost after the gateway. **Inbound:** each flow's first ~59 packets arrive normally, and every later packet arrives wrapped in an extra IPv4 header with TTL 63 and ID 0, the original header intact beneath it. That is a header created by a TTL-64 device one hop upstream: the ISP's first router. **Conclusion (superseded by the TTL-1 test below):** the device one hop upstream mishandles protocol-41 flows once it has seen ~30–60 packets of the same inner flow. In one direction it drops them, in the other it re-encapsulates them. The relay is not at fault, and nothing on the gateway can work around the outbound drop, because TCP cannot vary its ports. This needs fixing on the ISP side. |
| **TTL-1 test: the modem, not the ISP router** | The fiber terminates in an ISP-supplied Q1000K modem in bridge mode, between the gateway and the ISP's router. Tunnel packets sent with outer TTL 1 pass a bridge unchanged, and the ISP router answers each one with ICMP time exceeded. With a new inner flow per packet, all 300 got an answer at 100 packets/s. With one inner flow, answers stopped after packet 44, at the same rate. So the packets stop before they reach the router's TTL check. A flow-acceleration engine that tracks the IPv6 flow inside the tunnel fits a Broadcom-based modem (the Q1000K) far better than the ISP router. The inbound re-wrapping fits too: its TTL 63 is the inner hop limit (64) minus one, which is how a 6rd encapsulator sets it. The fix is a modem without that offload (firmware fix, an acceleration toggle, or a plain ONT), not anything on the UniFi side. |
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
