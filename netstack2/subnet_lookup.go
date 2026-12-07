package netstack2

import (
	"net/netip"
	"sync"

	"github.com/gaissmai/bart"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// SubnetLookup provides fast IP subnet and port matching using BART (Binary Aggregated Range Tree)
// This uses BART Table for O(log n) prefix matching with Supernets() for efficient lookups
//
// Architecture:
// - Two-level BART structure for matching both source AND destination prefixes
// - Level 1: Source prefix -> Level 2 (destination prefix -> rules)
// - This reduces search space: only check destination prefixes for matching source prefixes
type SubnetLookup struct {
	mu sync.RWMutex
	// Two-level BART structure:
	// Level 1: Source prefix -> Level 2 (destination prefix -> rules)
	// This allows us to first match source prefix, then only check destination prefixes
	// for matching source prefixes, reducing the search space significantly
	sourceTrie *bart.Table[*destTrie]
}

// destTrie is a BART for destination prefixes, containing the actual rules
type destTrie struct {
	trie  *bart.Table[[]*SubnetRule]
	rules []*SubnetRule // All rules for this source prefix (for iteration if needed)
}

// NewSubnetLookup creates a new subnet lookup table using BART
func NewSubnetLookup() *SubnetLookup {
	return &SubnetLookup{
		sourceTrie: &bart.Table[*destTrie]{},
	}
}

// prefixEqual compares two prefixes after masking to handle host bits correctly.
// For example, 10.0.0.5/24 and 10.0.0.0/24 are treated as equal.
func prefixEqual(a, b netip.Prefix) bool {
	return a.Masked() == b.Masked()
}

// AddSubnet adds a subnet rule to the lookup table.
// If rule.PortRanges is nil or empty, all ports are allowed.
// rule.RewriteTo can be either an IP/CIDR (e.g., "192.168.1.1/32") or a domain name (e.g., "example.com").
// HTTP proxy behaviour is driven by rule.Protocol, rule.HTTPTargets, rule.TLSCert, and rule.TLSKey.
func (sl *SubnetLookup) AddSubnet(rule SubnetRule) {
	sl.mu.Lock()
	defer sl.mu.Unlock()

	sl.addSubnetLocked(rule)
}

// addSubnetLocked is the lock-free body of AddSubnet, factored out so
// ReplaceAll can insert many rules under a single lock acquisition.
// Callers must hold sl.mu for writing.
func (sl *SubnetLookup) addSubnetLocked(rule SubnetRule) {
	rulePtr := &rule

	// Canonicalize source prefix to handle host bits correctly
	canonicalSourcePrefix := rule.SourcePrefix.Masked()

	// Get or create destination trie for this source prefix
	destTriePtr, exists := sl.sourceTrie.Get(canonicalSourcePrefix)
	if !exists {
		// Create new destination trie for this source prefix
		destTriePtr = &destTrie{
			trie:  &bart.Table[[]*SubnetRule]{},
			rules: make([]*SubnetRule, 0),
		}
		sl.sourceTrie.Insert(canonicalSourcePrefix, destTriePtr)
	}

	// Canonicalize destination prefix to handle host bits correctly
	// BART masks prefixes internally, so we need to match that behavior in our bookkeeping
	canonicalDestPrefix := rule.DestPrefix.Masked()

	// Several resources may share the same (sourcePrefix, destPrefix), e.g. two
	// host resources on one IP with different ports. They coexist; only a rule
	// of the same resource is replaced.
	existing, _ := destTriePtr.trie.Get(canonicalDestPrefix)
	destTriePtr.trie.Insert(canonicalDestPrefix, append(withoutRule(existing, canonicalSourcePrefix, canonicalDestPrefix, rule.ResourceId), rulePtr))
	destTriePtr.rules = append(withoutRule(destTriePtr.rules, canonicalSourcePrefix, canonicalDestPrefix, rule.ResourceId), rulePtr)
}

// withoutRule returns a new slice holding rules except the one identified by
// (sourcePrefix, destPrefix, resourceId). Prefixes are compared canonically to
// handle cases like 10.0.0.5/24 vs 10.0.0.0/24.
func withoutRule(rules []*SubnetRule, sourcePrefix, destPrefix netip.Prefix, resourceId int) []*SubnetRule {
	kept := make([]*SubnetRule, 0, len(rules)+1)
	for _, r := range rules {
		if r.ResourceId != resourceId || !prefixEqual(r.DestPrefix, destPrefix) || !prefixEqual(r.SourcePrefix, sourcePrefix) {
			kept = append(kept, r)
		}
	}
	return kept
}

// ReplaceAll atomically replaces the entire rule set with the given rules.
// This guarantees no stale rule can survive a sync, even when a rule's key
// (SourcePrefix, DestPrefix) is unchanged but other fields (e.g. RewriteTo)
// differ - a case that an add/remove diff keyed only on prefixes would miss.
func (sl *SubnetLookup) ReplaceAll(rules []SubnetRule) {
	sl.mu.Lock()
	defer sl.mu.Unlock()

	sl.sourceTrie = &bart.Table[*destTrie]{}

	for _, rule := range rules {
		sl.addSubnetLocked(rule)
	}
}

// RemoveSubnet removes the rule of resourceId for (sourcePrefix, destPrefix),
// leaving rules of other resources on the same prefixes in place.
func (sl *SubnetLookup) RemoveSubnet(sourcePrefix, destPrefix netip.Prefix, resourceId int) {
	sl.mu.Lock()
	defer sl.mu.Unlock()

	// Canonicalize prefixes to handle host bits correctly
	canonicalSourcePrefix := sourcePrefix.Masked()
	canonicalDestPrefix := destPrefix.Masked()

	destTriePtr, exists := sl.sourceTrie.Get(canonicalSourcePrefix)
	if !exists {
		return
	}

	existing, _ := destTriePtr.trie.Get(canonicalDestPrefix)
	if remaining := withoutRule(existing, canonicalSourcePrefix, canonicalDestPrefix, resourceId); len(remaining) > 0 {
		destTriePtr.trie.Insert(canonicalDestPrefix, remaining)
	} else {
		destTriePtr.trie.Delete(canonicalDestPrefix)
	}
	destTriePtr.rules = withoutRule(destTriePtr.rules, canonicalSourcePrefix, canonicalDestPrefix, resourceId)

	// Check if the trie is actually empty using BART's Size() method
	// This is more efficient than iterating and ensures we clean up empty tries
	// even if there were stale entries in the rules slice (which shouldn't happen
	// with proper canonicalization, but this provides a definitive check)
	if destTriePtr.trie.Size() == 0 {
		sl.sourceTrie.Delete(canonicalSourcePrefix)
	}
}

// Match checks if a source IP, destination IP, port, and protocol match any subnet rule
// Returns the matched rule if ALL of these conditions are met:
//   - The source IP is in the rule's source prefix
//   - The destination IP is in the rule's destination prefix
//   - The port is in an allowed range (or no port restrictions exist)
//   - The protocol matches (or the port range allows both protocols)
//
// proto should be header.TCPProtocolNumber, header.UDPProtocolNumber, or header.ICMPv4ProtocolNumber
// Returns nil if no rule matches
// This uses BART's Supernets() for O(log n) prefix matching instead of O(n) iteration
func (sl *SubnetLookup) Match(srcIP, dstIP netip.Addr, port uint16, proto tcpip.TransportProtocolNumber) *SubnetRule {
	sl.mu.RLock()
	defer sl.mu.RUnlock()

	// Convert IP addresses to /32 (IPv4) or /128 (IPv6) prefixes
	// Supernets() finds all prefixes that contain this IP (i.e., are supernets of /32 or /128)
	srcPrefix := netip.PrefixFrom(srcIP, srcIP.BitLen())
	dstPrefix := netip.PrefixFrom(dstIP, dstIP.BitLen())

	// Step 1: Find all source prefixes that contain srcIP using BART's Supernets
	// This is O(log n) instead of O(n) iteration
	// Supernets returns all prefixes that are supernets (contain) the given prefix
	for _, destTriePtr := range sl.sourceTrie.Supernets(srcPrefix) {
		if destTriePtr == nil {
			continue
		}

		// Supernets() yields longest-prefix-match first, then progressively
		// less specific. Once a more specific, non-catch-all destination
		// rule has been seen and rejected (wrong port/protocol), a
		// 0.0.0.0/0 (or ::/0) exit-node rule must not be allowed to rescue
		// it - "whole subnet" routing only applies when no more specific
		// resource covers this destination at all. Fallthrough between two
		// specific (non-catch-all) rules is intentional and unaffected.
		sawRejectedSpecificDest := false

		// Step 2: Find all destination prefixes that contain dstIP
		// This is also O(log n) for each matching source prefix
		for destPrefix, rules := range destTriePtr.trie.Supernets(dstPrefix) {
			if rules == nil {
				continue
			}

			isCatchAll := destPrefix.Bits() == 0
			if isCatchAll && sawRejectedSpecificDest {
				return nil
			}

			// Step 3: Check each rule for ICMP and port restrictions
			icmpDisabled := false
			for _, rule := range rules {
				// Handle ICMP before port range check — ICMP has no ports
				if proto == header.ICMPv4ProtocolNumber || proto == header.ICMPv6ProtocolNumber {
					if rule.DisableIcmp {
						// Another resource on the same prefixes may still allow ICMP
						icmpDisabled = true
						continue
					}
					// ICMP is allowed; port ranges don't apply to ICMP
					return rule
				}

				// Check port restrictions
				if len(rule.PortRanges) == 0 {
					// No port restrictions, match!
					return rule
				}

				// Check if port and protocol are in any of the allowed ranges
				for _, pr := range rule.PortRanges {
					if port >= pr.Min && port <= pr.Max {
						// Check protocol compatibility
						if pr.Protocol == "" {
							// Empty protocol means allow both TCP and UDP
							return rule
						}
						// Check if the packet protocol matches the port range protocol
						if (pr.Protocol == "tcp" && proto == header.TCPProtocolNumber) ||
							(pr.Protocol == "udp" && proto == header.UDPProtocolNumber) {
							return rule
						}
						// Port matches but protocol doesn't - continue checking other ranges
					}
				}
			}

			if icmpDisabled {
				return nil
			}

			if !isCatchAll {
				sawRejectedSpecificDest = true
			}
		}
	}

	return nil
}
