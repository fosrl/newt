# Newt
[![PkgGoDev](https://pkg.go.dev/badge/github.com/fosrl/newt)](https://pkg.go.dev/github.com/fosrl/newt)
[![GitHub License](https://img.shields.io/github/license/fosrl/newt)](https://github.com/fosrl/newt/blob/main/LICENSE)
[![Go Report Card](https://goreportcard.com/badge/github.com/fosrl/newt)](https://goreportcard.com/report/github.com/fosrl/newt)

> [!NOTE]
> Newt is being phased out in favor of the [Pangolin CLI](https://github.com/fosrl/cli). Use `pangolin up site`

Newt is a fully user space [WireGuard](https://www.wireguard.com/) tunnel client and TCP/UDP proxy, designed to securely expose private resources controlled by Pangolin. By using Newt, you don't need to manage complex WireGuard tunnels and NATing.

### Installation and Documentation

Newt is used with Pangolin and Gerbil as part of the larger system. See documentation below:

-   [Full Documentation](https://docs.pangolin.net/manage/sites/understanding-sites)

## Key Functions

### Registers with Pangolin

Using the Newt ID and a secret, the client will make HTTP requests to Pangolin to receive a session token. Using that token, it will connect to a websocket and maintain that connection. Control messages will be sent over the websocket.

### Receives WireGuard Control Messages

When Newt receives WireGuard control messages, it will use the information encoded (endpoint, public key) to bring up a WireGuard tunnel using [netstack](https://github.com/WireGuard/wireguard-go/blob/master/tun/netstack/examples/http_server.go) fully in user space. It will ping over the tunnel to ensure the peer on the Gerbil side is brought up.

### Receives Proxy Control Messages

When Newt receives WireGuard control messages, it will use the information encoded to create a local low level TCP and UDP proxies attached to the virtual tunnel in order to relay traffic to programmed targets.

## Kubernetes Service Annotations

Run Newt with `--kubernetes` (`KUBERNETES_ENABLED=true`) to create Pangolin resources from annotations on Kubernetes Services, the same way Docker labels work. Use `--kubernetes-namespace` (`KUBERNETES_NAMESPACE`) to watch a single namespace instead of all of them, or `--kubernetes-own-namespace` (`KUBERNETES_OWN_NAMESPACE=true`) to watch only the namespace Newt runs in, and `--kubeconfig` to run outside the cluster. Newt needs `get`, `list` and `watch` on `services`; see [examples/kubernetes-services.yaml](examples/kubernetes-services.yaml) for RBAC and annotated Services.

Annotations use the Docker label keys, with array indexes written as dotted numbers because Kubernetes does not allow `[` or `]` in annotation keys. A YAML blueprint snippet in `pangolin.net/blueprint` is also supported.

```yaml
metadata:
  annotations:
    pangolin.public-resources.web.full-domain: web.example.com
    pangolin.public-resources.web.protocol: http
    pangolin.public-resources.web.targets.0.method: http
```

Targets default to `<service>.<namespace>.svc` and the first Service port. Docker and Kubernetes can be enabled together.

Target indexes are local to each Service, and `targets.<property>` without an index means the Service's first target. Several Services can therefore add targets to one resource (for example path-based routes on a shared domain) without coordinating indexes: Newt numbers each resource's targets across all Services, oldest Service first. Each target is named `<namespace>/<service>` (or `<namespace>/<service>/<index>` when a Service has several targets for the resource) unless it sets `targets.name`, so Pangolin keeps the other targets in place when a Service is added or removed.

## Build

### Binary

Make sure to have Go 1.26 installed.

```bash
make
```

### Nix Flake

```bash
nix build
```

Binary will be at `./result/bin/newt`

Development shell available with `nix develop`

## Licensing

Newt is dual licensed under the AGPLv3 and the Fossorial Commercial license. For inquiries about commercial licensing, please contact us.

## Contributions

Please see [CONTRIBUTIONS](./CONTRIBUTING.md) in the repository for guidelines and best practices.
