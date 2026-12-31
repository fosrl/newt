# newt - agent guide

newt is the Pangolin site connector. olm imports packages from this repo
(`holepunch`, `bind`, `tcprelay`, `util`, `network`), so changes to them affect clients too.

| Topic | File |
| --- | --- |
| IPv6, hole punching, router port mapping, local endpoints | `docs/direct-connections.md` |
| The WireGuard device: exit node and clients on one socket, keeping them apart | `docs/wireguard-device.md` |
| TCP to exit nodes when the network blocks UDP | `docs/tcp-relay.md` |

New websocket messages have to be ignorable by older servers and clients.
