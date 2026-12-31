# TCP relay

What newt and olm do when the network blocks UDP. The whole design is in
`docs/tcp-relay.md` in the pangolin repo, and the protocol in the same file in the
gerbil repo. olm uses the `holepunch`, `bind` and `tcprelay` packages from here.

| File | What it does |
| --- | --- |
| `tcprelay/tcprelay.go` | Connects to an exit node on port 443 and sends packets as frames |
| `holepunch/udpcheck.go` | Decides per exit node whether its relay port is reached over UDP or TCP |
| `bind/shared_bind.go` | `SetRelay`: sends what is meant for an address somewhere else than the UDP socket |
| `bind/fallback_bind.go` | The same decision for newt's own tunnel to the exit node |

There are two decisions because there are two paths, and a firewall can block
either port.

## Relay port: hole punches, and olm's relayed traffic

`udpCheck` sends gerbil the request that is also used to find the public IPv6
address (`reflectRequest`) every 30s, and on hole punches that were asked for. After
3 requests without a reply, or 6 if UDP worked before, it connects over TCP. Only
if that works does UDP count as blocked. A gerbil without the TCP relay is also one
that may not reply, so silence alone says nothing.

On TCP it asks every 15s. 3 replies in a row bring it back to UDP. The number
doubles each time UDP fails again afterwards, so that a flaky network doesn't make it
switch all the time. A network change (`RefreshAddresses`) starts over.

Details that are easy to break:

- The check has a socket of its own. The shared one is only read while WireGuard is
  up, and olm can't register without a hole punch, so it has to know before that.
- After switching either way it sends a hole punch right away. Until then gerbil
  doesn't know which client the packets are from and drops them.
- Packets from TCP must not go through `InjectPacket`, which marks their address as
  reached through newt's netstack.

## WireGuard port: newt's tunnel

The kernel's WireGuard answers nothing but handshakes, so those are the check. When
one gets no answer for 3s (two in a row if UDP worked before), `FallbackBind`
connects over TCP and sends it there again. If that isn't answered either, it goes
back to UDP and tries again later.

On TCP it sends a handshake over UDP after 1 minute, then less and less often, up to
every 10 minutes. The current session keeps working over TCP meanwhile, so a failed
try goes unnoticed.

The exit node shares its device with the clients (`wireguard-device.md`), so
`FallbackBind` only looks at packets from and to the exit node's endpoint. It has to
start before the peer is added, which sends a handshake at once.

## Buffers

Every buffer in front of the TCP connection adds delay for all traffic in the tunnel.
So the queue holds 128 packets and the kernel at most 64 KB that it can't send yet
(`limitUnsent`, Linux and macOS). What doesn't fit is dropped, which is what slows
down the connections inside. With 512 packets and the kernel's defaults, ping
during a download went from 31ms to 600ms.

## Turning it off

`--disable-tcp-relay`, `DISABLE_TCP_RELAY=true` or `"disableTcpRelay": true`, in newt
and olm.
