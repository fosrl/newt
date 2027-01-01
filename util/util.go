package util

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	mathrand "math/rand/v2"

	"github.com/fosrl/newt/logger"
	"golang.zx2c4.com/wireguard/device"
)

// splitDomainHostPort strips a protocol prefix/trailing slash from domain and
// separates it into host and port (port may be ""). If host is already a
// literal IP address (v4 or v6, brackets stripped), literalIP is non-nil and
// resolution can be skipped entirely.
func splitDomainHostPort(domain string) (host, port string, literalIP net.IP) {
	domain = strings.TrimSpace(domain)
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimSuffix(domain, "/")

	host, port, err := net.SplitHostPort(domain)
	if err != nil {
		// No port found, use the domain as is
		host = domain
		port = ""
	}

	// Check if host is already an IP address (IPv4 or IPv6)
	// For IPv6, the host from SplitHostPort will already have brackets stripped
	// but if there was no port, we need to handle bracketed IPv6 addresses
	cleanHost := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return host, port, net.ParseIP(cleanHost)
}

// dnsLookupTimeout bounds a lookup against one DNS server. Without it a server
// that never answers, such as one from the network the device just left,
// holds a lookup for up to 20 seconds.
const dnsLookupTimeout = 3 * time.Second

// resolveIPs looks up every address (all families) for host, preferring the
// given upstream DNS servers (each queried directly over UDP) when provided.
// If every upstream server is unreachable - e.g. the only configured/system
// DNS server is only reachable over an address family this process's own
// socket path doesn't currently have a route for (IPv6-only mobile networks
// commonly hand out IPv6-only resolvers) - this falls back to the platform's
// own resolver, which routes independently of our socket path and reliably
// works even then. See https://github.com/fosrl/android/issues/42 and
// https://github.com/fosrl/pangolin/issues/3471.
func resolveIPs(host string, publicDNS []string) ([]net.IP, error) {
	if len(publicDNS) == 0 {
		return net.LookupIP(host)
	}

	var lastErr error
	for _, server := range publicDNS {
		// Ensure the upstream DNS address has a port
		dnsAddr := server
		if _, _, err := net.SplitHostPort(dnsAddr); err != nil {
			// No port specified, default to 53
			dnsAddr = net.JoinHostPort(server, "53")
		}

		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{}
				return d.DialContext(ctx, "udp", dnsAddr)
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
		ips, err := resolver.LookupIP(ctx, "ip", host)
		cancel()
		if err == nil {
			return ips, nil
		}
		lastErr = err
	}

	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	if ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host); err == nil {
		logger.Debug("All upstream DNS servers failed to resolve %s (%v), falling back to platform resolver", host, lastErr)
		return ips, nil
	}

	return nil, fmt.Errorf("DNS lookup failed using all upstream servers: %v", lastErr)
}

// ResolveDomainUpstream resolves domain to the single address this host
// should use to reach it (see orderCandidates), as "ip:port" (or a bare ip if
// domain had no port).
func ResolveDomainUpstream(domain string, publicDNS []string) (string, error) {
	host, port, literalIP := splitDomainHostPort(domain)
	if literalIP != nil {
		if port != "" {
			return net.JoinHostPort(literalIP.String(), port), nil
		}
		return literalIP.String(), nil
	}

	ips, err := resolveIPs(host, publicDNS)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no IP addresses found for domain %s", host)
	}

	ipAddr := orderCandidates(ips)[0].String()
	if port != "" {
		ipAddr = net.JoinHostPort(ipAddr, port)
	}
	return ipAddr, nil
}

func ResolveDomain(domain string) (string, error) {
	return ResolveDomainUpstream(domain, nil)
}

// ResolveDomainIPv4FirstUpstream resolves domain to its first IPv4 address
// (or its first address if it has no IPv4 one), whatever this host's routes
// are, as "ip:port" (or a bare ip if domain had no port).
//
// Unlike ResolveDomainUpstream, the answer doesn't depend on the network the
// host is on, so it suits state that is added under one name and removed
// later under the same name, such as olm's gateway bypass routes: those are
// IPv4 host routes, and resolving again on removal has to find the address
// the route was added for.
func ResolveDomainIPv4FirstUpstream(domain string, publicDNS []string) (string, error) {
	host, port, literalIP := splitDomainHostPort(domain)
	if literalIP != nil {
		if port != "" {
			return net.JoinHostPort(literalIP.String(), port), nil
		}
		return literalIP.String(), nil
	}

	ips, err := resolveIPs(host, publicDNS)
	if err != nil {
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no IP addresses found for domain %s", host)
	}

	ip := ips[0]
	for _, candidate := range ips {
		if v4 := candidate.To4(); v4 != nil {
			ip = v4
			break
		}
	}
	ipAddr := ip.String()
	if port != "" {
		ipAddr = net.JoinHostPort(ipAddr, port)
	}
	return ipAddr, nil
}

// ResolveDomainAllUpstream resolves domain to every candidate address (all
// families, deduplicated), each formatted as "ip:port" (or bare ip if domain
// had no port), in preference order (see orderCandidates). The first entry is
// always the address ResolveDomainUpstream returns; callers that can fall
// back (hole punching, dialing the server) try the rest in order. See
// https://github.com/fosrl/olm/issues/108.
func ResolveDomainAllUpstream(domain string, publicDNS []string) ([]string, error) {
	host, port, literalIP := splitDomainHostPort(domain)
	if literalIP != nil {
		if port != "" {
			return []string{net.JoinHostPort(literalIP.String(), port)}, nil
		}
		return []string{literalIP.String()}, nil
	}

	ips, err := resolveIPs(host, publicDNS)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses found for domain %s", host)
	}

	ordered := orderCandidates(ips)
	results := make([]string, 0, len(ordered))
	for _, ip := range ordered {
		s := ip.String()
		if port != "" {
			s = net.JoinHostPort(s, port)
		}
		results = append(results, s)
	}
	return results, nil
}

// WithDefaultPort returns endpoint as host:port, adding port when endpoint has
// none. Bare and bracketed IPv6 literals ("2001:db8::1", "[2001:db8::1]") get
// the port too; checking for a ":" would take them as already having one.
func WithDefaultPort(endpoint string, port int) string {
	if _, _, err := net.SplitHostPort(endpoint); err == nil {
		return endpoint
	}
	host := strings.TrimSuffix(strings.TrimPrefix(endpoint, "["), "]")
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// ResolveDomainAll is ResolveDomainAllUpstream using only the system/platform
// resolver (no explicit upstream DNS servers).
func ResolveDomainAll(domain string) ([]string, error) {
	return ResolveDomainAllUpstream(domain, nil)
}

func ParseLogLevel(level string) logger.LogLevel {
	switch strings.ToUpper(level) {
	case "DEBUG":
		return logger.DEBUG
	case "INFO":
		return logger.INFO
	case "WARN":
		return logger.WARN
	case "ERROR":
		return logger.ERROR
	case "FATAL":
		return logger.FATAL
	default:
		return logger.INFO // default to INFO if invalid level provided
	}
}

// find an available UDP port in the range [minPort, maxPort] and also the next port for the wgtester
func FindAvailableUDPPort(minPort, maxPort uint16) (uint16, error) {
	if maxPort < minPort {
		return 0, fmt.Errorf("invalid port range: min=%d, max=%d", minPort, maxPort)
	}

	// We need to check port+1 as well, so adjust the max port to avoid going out of range
	adjustedMaxPort := maxPort - 1
	if adjustedMaxPort < minPort {
		return 0, fmt.Errorf("insufficient port range to find consecutive ports: min=%d, max=%d", minPort, maxPort)
	}

	// Create a slice of all ports in the range (excluding the last one)
	portRange := make([]uint16, adjustedMaxPort-minPort+1)
	for i := range portRange {
		portRange[i] = minPort + uint16(i)
	}

	// Fisher-Yates shuffle to randomize the port order
	for i := len(portRange) - 1; i > 0; i-- {
		j := mathrand.IntN(i + 1)
		portRange[i], portRange[j] = portRange[j], portRange[i]
	}

	// Try each port in the randomized order
	for _, port := range portRange {
		// Check if port is available
		addr1 := &net.UDPAddr{
			IP:   net.ParseIP("127.0.0.1"),
			Port: int(port),
		}
		conn1, err1 := net.ListenUDP("udp", addr1)
		if err1 != nil {
			continue // Port is in use or there was an error, try next port
		}

		conn1.Close()
		return port, nil
	}

	return 0, fmt.Errorf("no available consecutive UDP ports found in range %d-%d", minPort, maxPort)
}

// FixKey converts a base64 WireGuard key to the hex form used by the UAPI.
// It returns an error if the key is not valid base64 or not 32 bytes long.
func FixKey(key string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil {
		return "", fmt.Errorf("decode base64 key: %w", err)
	}
	if len(decoded) != wgKeyLen {
		return "", fmt.Errorf("invalid key length: got %d bytes, want %d", len(decoded), wgKeyLen)
	}
	return hex.EncodeToString(decoded), nil
}

// UnfixKey is the opposite of FixKey: it converts a hex UAPI key to base64.
func UnfixKey(hexKey string) (string, error) {
	decoded, err := hex.DecodeString(hexKey)
	if err != nil {
		return "", fmt.Errorf("decode hex key: %w", err)
	}
	if len(decoded) != wgKeyLen {
		return "", fmt.Errorf("invalid key length: got %d bytes, want %d", len(decoded), wgKeyLen)
	}
	return base64.StdEncoding.EncodeToString(decoded), nil
}

const wgKeyLen = 32

func MapToWireGuardLogLevel(level logger.LogLevel) int {
	switch level {
	case logger.DEBUG:
		return device.LogLevelVerbose
	// case logger.INFO:
	// return device.LogLevel
	case logger.WARN:
		return device.LogLevelError
	case logger.ERROR, logger.FATAL:
		return device.LogLevelSilent
	default:
		return device.LogLevelSilent
	}
}

// GetProtocol returns protocol number from IPv4 packet (fast path)
func GetProtocol(packet []byte) (uint8, bool) {
	if len(packet) < 20 {
		return 0, false
	}
	version := packet[0] >> 4
	if version == 4 {
		return packet[9], true
	} else if version == 6 {
		if len(packet) < 40 {
			return 0, false
		}
		return packet[6], true
	}
	return 0, false
}

// GetDestPort returns destination port from TCP/UDP packet (fast path)
func GetDestPort(packet []byte) (uint16, bool) {
	if len(packet) < 20 {
		return 0, false
	}

	version := packet[0] >> 4
	var headerLen int

	if version == 4 {
		ihl := packet[0] & 0x0F
		headerLen = int(ihl) * 4
		if len(packet) < headerLen+4 {
			return 0, false
		}
	} else if version == 6 {
		headerLen = 40
		if len(packet) < headerLen+4 {
			return 0, false
		}
	} else {
		return 0, false
	}

	// Destination port is at bytes 2-3 of TCP/UDP header
	port := binary.BigEndian.Uint16(packet[headerLen+2 : headerLen+4])
	return port, true
}
