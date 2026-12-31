# Direct connections

How newt makes a site reachable without the relay. The protocol, the server's part
and the reasons for the design are in `docs/direct-connections.md` in the pangolin
repo. Read that first. olm uses the `holepunch`, `bind`, `util` and `network`
packages from here, so changes to them affect clients too.

## Where the code is

| File | What it does |
| --- | --- |
| `clients/direct_endpoints.go` | Collects the site's endpoints and reports changes |
| `clients/clients.go` | `handlePunchPeer` sends packets to the clients the server lists |
| `holepunch/ipv6.go` | `PublicIPv6Endpoint`: finds the public IPv6 endpoint of the shared socket |
| `bind/shared_bind.go` | Recognizes the reflection reply among WireGuard packets |
| `network/localendpoints.go` | Lists and orders the endpoints |
| `network/gateway*.go` | Finds the default IPv4 gateway, per platform |
| `portmap/` | PCP and NAT-PMP (`pmp.go`), UPnP (`upnp.go`), and the renewal loop (`portmap.go`) |
| `util/route.go` | `IPv6Source`, `IsPublicIPv6`, `IsPublicIPv4` |

## IPv6 endpoint

1. Up to 4 exit nodes with an IPv6 address are asked which address they see, 3
   times, 600ms apart. Gerbil allows 2 requests per second.
2. An answer that isn't public IPv6 is ignored. Once every server has given such
   an answer, newt stops waiting.
3. Without a usable answer it takes the host's own source address, if that is
   public. Behind NAT66 it isn't, so NAT66 needs a gerbil that is reachable over
   IPv6.

Details that are easy to break:

- Replies arrive on the shared socket, which is only read once the WireGuard
  device is up. newt starts it before anything else (`wireguard-device.md`).
- Newt resolves the exit node to one address before it starts punching.
  `ExitNode.Hostname` keeps the name, because the AAAA record can't be found from
  an IPv4 address. Without it, reflection never ran in newt, and only the NAT66
  test showed it.
- On Windows, `SharedBind` has a socket for each address family (`SeparateIPv6Socket`
  says why), both on the same port. `SupportsIPv6` is false if the IPv6 one couldn't be
  opened.
- If the user limits `localEndpointInterfaces`, an IPv6 address on an interface
  they left out isn't reported.

## Order of the endpoints

Clients try the list from the top:

1. endpoints the user configured
2. discovered addresses, physical interfaces first. The IPv6 address found above
   goes before the host's other public ones: replies are sent from it, and a
   client's firewall drops replies from another address
3. the mapped port, which only helps clients outside the network

The list is checked again every 5 minutes and on route changes. Changes are sent
with `newt/wg/local-endpoints`.

## Port mapping

On by default. Turn it off with `--disable-port-mapping`,
`DISABLE_PORT_MAPPING=true` or `"disablePortMapping": true` in the config file.

- The protocols are tried in the order PCP, NAT-PMP, UPnP. A renewal starts with
  the one that worked.
- A mapping is requested for 2 hours and renewed after half the granted time, at
  most every 20 minutes, so one lost to a router reboot comes back soon.
- After a failure it retries in 1 minute, doubling up to 30.
- A new gateway or local address starts over at once.
- It is released on shutdown. Newt waits up to 3 seconds for that.
- It is skipped if the host already has a public IPv4 address.
- A mapping whose external address isn't public (double NAT, carrier-grade NAT)
  is released and not reported.
- The router has to be the default gateway, so newt in a Docker bridge network
  needs host networking.

UPnP uses `github.com/huin/goupnp`. When dependencies change, `vendorHash` in
`flake.nix` has to be updated.

## Tests

`go test ./holepunch ./portmap ./network ./clients`. `pmpServer` and
`hostIPv6Source` are variables so that tests can replace them.
