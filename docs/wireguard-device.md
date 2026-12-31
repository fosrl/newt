# The WireGuard device

newt has one WireGuard device, with one UDP socket and one key. Its peers are the
exit node and the clients. There used to be two devices, each with its own socket.

| File | What it does |
| --- | --- |
| `wgdevice/device.go` | Starts the device and changes its peers |
| `wgdevice/mux.go` | The TUN device WireGuard sees, with the two interfaces behind it |
| `wgdevice/owners.go` | Which peer an address belongs to |
| `bind/fallback_bind.go` | TCP for the exit node when UDP is blocked, see `tcp-relay.md` |
| `bind/shared_bind.go` | The socket, also used for hole punches |

`Newt.openDevice` creates the device at startup. It stays until newt exits or
restarts. What changes on a reconnect is the exit node peer and the main interface.

## Two interfaces

The main tunnel and the clients' tunnels each keep an interface of their own, except
with `--native` (below). This matters for access: what listens on the main tunnel
(targets, browser gateway) trusts the exit node and doesn't check who connects. A
client must never get there.

So the mux looks at the source address of every decrypted packet. If it belongs to
the exit node the packet goes to the main interface, and everything else goes to the
clients' one. WireGuard has already checked that the address belongs to the peer.
The table in `owners.go` has the same prefixes as WireGuard's allowed IPs, so all
changes to peers have to go through `Device`. Don't call `IpcSet` around it.

- When a prefix is added or taken away, the order of the two tables is chosen so that
  a client's packet never counts as the exit node's in between.
- If a client and the exit node have exactly the same prefix, the exit node gets it
  and newt logs a warning. The client gets it when the exit node loses it.
- A client's address inside a larger subnet of the exit node works for the client,
  and the site can't reach that address behind the exit node.

## Native interfaces

| Option | Main tunnel | Clients |
| --- | --- | --- |
| none | netstack | netstack, with newt's proxy |
| `--native-main` | OS interface | netstack, with newt's proxy |
| `--native` | OS interface | the same OS interface |

With `--native` nothing in newt checks what a client may reach. Aliases, access rules
and SSH through newt don't work, the host routes and filters. That is why
`--native-main` still exists and must not become another name for `--native`.

The shared interface is created with the device and stays through reconnects. Only
addresses and routes change:

- The kernel would accept a client's packet to the site's address on the main tunnel.
  The mux drops those (`SetMainAddress`), since what listens there trusts the exit node.
- The interface has two addresses, and the exit node only accepts one of them as the
  source. `LinuxSetRouteSource` puts it on the routes.

## Relayed clients

A client without a direct connection sends its WireGuard packets to gerbil, which
sends them to the site's address in the main tunnel, on the WireGuard port. They go
through the device twice:

1. The packet from the exit node is decrypted and goes to the main interface.
2. `StartDirectUDPRelay` listens there and gives the payload to
   `SharedBind.InjectPacket`. The device decrypts it as the client's.

Replies take the same way back: `SharedBind` remembers which endpoints came in like
this and sends to them through the main netstack. With a native main interface the
kernel does it, since the socket listens on all addresses.

Nothing on this way may wait. The device's own reader empties the main netstack's
queue, so if a reply waited for room there, the reader could end up waiting for
itself. That is why the queue in `netstack2/outbound.go` drops UDP when it is full.
`TestRelayedClientThroughMainTunnel` moves enough data to notice.

## Speed

- A netstack hands over packets in batches. Before, it was one packet per read.
- The netstacks don't use segmentation offload for TCP, because connections could
  hang. See `outboundEndpoint` in `netstack2/outbound.go`.
- `SharedBind` uses UDP segmentation offload on Linux, like wireguard-go's own bind.
- The socket asks for 7 MB buffers. The default loses packets on fast uploads.
- TCP may only queue 4 packets. With a longer queue it sends its window in bursts,
  which overflow slow links, and the exit node's WireGuard drops everything past
  1024 packets. A longer queue is faster on a LAN and slower over the internet.
- The congestion control is reno. See `netstack2/tcp_options.go` for why it isn't cubic.

## Things to know

- Reconnecting keeps the source port. The main tunnel used to get a new one.
- `wg show` lists all peers on a native interface.
- The port is `--port` or random, for both tunnels.
