# newt - agent guide

newt is the Pangolin site connector. olm imports packages from this repo
(`holepunch`, `bind`, `util`, `network`), so changes to them affect clients too.

| Topic | File |
| --- | --- |
| IPv6, hole punching, router port mapping, local endpoints | `docs/direct-connections.md` |

New websocket messages have to be ignorable by older servers and clients.
