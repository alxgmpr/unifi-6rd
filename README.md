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
| **Bulk IPv6 traffic** | **Broken.** TCP downloads stall after roughly 25 KB on every CDN tried. On the `sit` device, `Ip6InTruncatedPkts` and `Ip6InHdrErrors` together reach about half of received packets. Inbound protocol-41 packets never appear in tcpdump (on the WAN interface, its parent switch interface, or `any`), nor in iptables `INPUT` counters, yet they reach the `sit` device. This holds even with ECM acceleration stopped (`front_end_ipv4_stop`, `defunct_all`). While the flow is accelerated, SFE counts `NOT_SUPPORT_6RD` exceptions. GRO on/off and tunnel MTU 1480/1420 made no difference. Suspected cause: the QCA NSS receive path, not yet confirmed. |
| **UniFi side effect** | Once a LAN has an IPv6 prefix, UniFi renders the management-access firewall policy into the **IPv4** table with an IPv6-only address set, which is empty there. All IPv4 access to the gateway's web UI and SSH from that LAN is then dropped. Recover over an SSH session that originates on the gateway, e.g. a local port forward to `127.0.0.1:443`. |
| Zone sets | `UBIOS6LAN_subnets` stayed empty after the injected PD. Unsolicited inbound was still dropped (it falls through to WAN→WAN, which drops new connections). With more than one IPv6 LAN, inter-VLAN IPv6 would likely be classed as LAN→WAN and allowed. |

## Open questions

- Where inbound protocol-41 traffic is consumed on the ipq9574 and why it
  arrives truncated, and whether a sysfs/debugfs switch can route it through
  the normal stack.
- Whether the management-access bug also hits with real DHCPv6-PD, or only
  with an injected prefix.
- Whether `CAP_NET_ADMIN` alone is enough to call the udapi hook, or the
  socket needs root.

## License

MIT
