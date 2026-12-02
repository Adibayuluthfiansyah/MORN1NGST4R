package addresspolicy

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// Config wires the dependencies of the single authoritative AddressPolicy
// (D-39, D-54, D-72, D-89).
type Config struct {
	OwnEndpoints        outbound.OwnEndpointProvider
	LabAuthorizer       outbound.LabAuthorizer
	LocalInterfaceAddrs func() ([]netip.Addr, error)
}

// Policy implements outbound.AddressPolicy with strict fail-closed precedence.
type Policy struct {
	ownEndpoints  outbound.OwnEndpointProvider
	labAuthorizer outbound.LabAuthorizer
	localAddrs    func() ([]netip.Addr, error)
}

// New constructs an AddressPolicy. Missing OwnEndpoints or LabAuthorizer
// causes fail-closed denials at evaluation time.
func New(cfg Config) *Policy {
	localFn := cfg.LocalInterfaceAddrs
	if localFn == nil {
		localFn = defaultLocalInterfaceAddrs
	}
	return &Policy{
		ownEndpoints:  cfg.OwnEndpoints,
		labAuthorizer: cfg.LabAuthorizer,
		localAddrs:    localFn,
	}
}

var (
	// D-72 five named cloud metadata addresses (never overridable by lab grants).
	d72CloudMetadata = []netip.Prefix{
		netip.MustParsePrefix("169.254.169.254/32"),
		netip.MustParsePrefix("fd00:ec2::254/128"),
		netip.MustParsePrefix("168.63.129.16/32"),
		netip.MustParsePrefix("fd20:ce::254/128"),
		netip.MustParsePrefix("100.100.100.200/32"),
	}

	// Embedded-IPv4 / SIIT / tunnel prefixes (D-39, D-88; never overridable).
	pfxSIIT       = netip.MustParsePrefix("::ffff:0:0:0/96")
	pfxIPv4Compat = netip.MustParsePrefix("::/96")
	pfxNAT64Well  = netip.MustParsePrefix("64:ff9b::/96")
	pfxNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	pfx6to4       = netip.MustParsePrefix("2002::/16")
	pfxTeredo     = netip.MustParsePrefix("2001::/32")

	// Non-overridable special classes.
	pfxUnspecV4    = netip.MustParsePrefix("0.0.0.0/8")
	pfxUnspecV6    = netip.MustParsePrefix("::/128")
	pfxLinkLocalV4 = netip.MustParsePrefix("169.254.0.0/16")
	pfxLinkLocalV6 = netip.MustParsePrefix("fe80::/10")
	pfxMulticastV4 = netip.MustParsePrefix("224.0.0.0/4")
	pfxMulticastV6 = netip.MustParsePrefix("ff00::/8")
	pfxBroadcastV4 = netip.MustParsePrefix("255.255.255.255/32")
	pfxReservedV4  = netip.MustParsePrefix("240.0.0.0/4")
	pfxGlobalV6    = netip.MustParsePrefix("2000::/3")

	// Lab-eligible non-public classes (D-32, D-47).
	pfxLoopbackV4 = netip.MustParsePrefix("127.0.0.0/8")
	pfxLoopbackV6 = netip.MustParsePrefix("::1/128")
	pfxPrivate10  = netip.MustParsePrefix("10.0.0.0/8")
	pfxPrivate172 = netip.MustParsePrefix("172.16.0.0/12")
	pfxPrivate192 = netip.MustParsePrefix("192.168.0.0/16")
	pfxCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	pfxULA        = netip.MustParsePrefix("fc00::/7")
)

// Evaluate applies the full fail-closed M9 address policy precedence.
func (p *Policy) Evaluate(ctx context.Context, req outbound.AddressCheckRequest) (outbound.AddressDecision, error) {
	if p == nil {
		return outbound.AddressDecision{Allowed: false, Reason: outbound.DenyInvalidAddress}, outbound.ErrAddressPolicyUnavailable
	}

	addr := req.Addr
	// 1. Invalid or zoned address -> DENY.
	if !addr.IsValid() || addr.Zone() != "" {
		return outbound.AddressDecision{Allowed: false, Reason: outbound.DenyInvalidAddress}, nil
	}

	// 2. Unmap IPv4-mapped IPv6 (::ffff:0:0/96) and evaluate against IPv4 rules.
	wasMappedV4 := addr.Is4In6()
	if wasMappedV4 {
		addr = addr.Unmap()
	}

	deny := func(reason outbound.DenyReason, pfx netip.Prefix) (outbound.AddressDecision, error) {
		return outbound.AddressDecision{
			Allowed:       false,
			Reason:        reason,
			MatchedPrefix: pfx,
			WasMappedV4:   wasMappedV4,
		}, nil
	}

	// 3. D-54 application-owned endpoint set must be available and complete
	// before ANY address can be authorized (fail closed).
	if p.ownEndpoints == nil {
		return deny(outbound.DenyOwnEndpointsIncomplete, netip.Prefix{})
	}
	ownSnap, err := p.ownEndpoints.Snapshot(ctx)
	if err != nil || !ownSnap.Complete {
		return deny(outbound.DenyOwnEndpointsIncomplete, netip.Prefix{})
	}
	localIfaces, err := p.localAddrs()
	if err != nil {
		return deny(outbound.DenyOwnEndpointsIncomplete, netip.Prefix{})
	}

	// 4. Embedded-IPv4 & SIIT IPv6 forms (D-39, D-88; never overridable).
	if addr.Is6() {
		switch {
		case pfxSIIT.Contains(addr):
			return deny(outbound.DenyEmbeddedIPv4SIIT, pfxSIIT)
		case pfxUnspecV6.Contains(addr):
			return deny(outbound.DenyUnspecified, pfxUnspecV6)
		case pfxIPv4Compat.Contains(addr) && !pfxLoopbackV6.Contains(addr):
			return deny(outbound.DenyEmbeddedIPv4Compat, pfxIPv4Compat)
		case pfxNAT64Well.Contains(addr):
			return deny(outbound.DenyEmbeddedIPv4Tunnel, pfxNAT64Well)
		case pfxNAT64Local.Contains(addr):
			return deny(outbound.DenyEmbeddedIPv4Tunnel, pfxNAT64Local)
		case pfx6to4.Contains(addr):
			return deny(outbound.DenyEmbeddedIPv4Tunnel, pfx6to4)
		case pfxTeredo.Contains(addr):
			return deny(outbound.DenyEmbeddedIPv4Tunnel, pfxTeredo)
		}
	}

	// 5. D-72 five named cloud metadata addresses (never overridable).
	for _, meta := range d72CloudMetadata {
		if meta.Contains(addr) {
			return deny(outbound.DenyCloudMetadata, meta)
		}
	}

	// 6. D-54 application-owned endpoint protection (never overridable).
	isLocalIface := isLocalInterfaceAddr(addr, localIfaces)
	isLoopback := pfxLoopbackV4.Contains(addr) || pfxLoopbackV6.Contains(addr)
	if matchesOwnEndpoint(addr, req.Port, ownSnap.Endpoints, isLocalIface, isLoopback) {
		return deny(outbound.DenyApplicationOwnedEndpoint, netip.PrefixFrom(addr, addr.BitLen()))
	}

	// 7. Non-overridable special classes (unspecified, link-local, multicast,
	// broadcast, reserved).
	if addr.Is4() {
		switch {
		case pfxUnspecV4.Contains(addr):
			return deny(outbound.DenyUnspecified, pfxUnspecV4)
		case pfxLinkLocalV4.Contains(addr):
			return deny(outbound.DenyLinkLocal, pfxLinkLocalV4)
		case pfxMulticastV4.Contains(addr):
			return deny(outbound.DenyMulticast, pfxMulticastV4)
		case pfxBroadcastV4.Contains(addr):
			return deny(outbound.DenyBroadcast, pfxBroadcastV4)
		case pfxReservedV4.Contains(addr):
			return deny(outbound.DenyReserved, pfxReservedV4)
		}
	} else {
		switch {
		case pfxLinkLocalV6.Contains(addr):
			return deny(outbound.DenyLinkLocal, pfxLinkLocalV6)
		case pfxMulticastV6.Contains(addr):
			return deny(outbound.DenyMulticast, pfxMulticastV6)
		}
	}

	// 8. Check if address falls in a lab-eligible class (loopback, RFC 1918,
	// CGNAT, ULA, or non-owned local interface).
	labEligibleReason, labPfx, labEligible := classifyLabEligible(addr, isLocalIface)
	if labEligible {
		if req.Origin == outbound.OriginInitialTarget {
			return p.evaluateLabExemption(ctx, req, addr, wasMappedV4, isLoopback || isLocalIface, labEligibleReason, labPfx)
		}
		return deny(labEligibleReason, labPfx)
	}

	// 9. IANA special-purpose longest-prefix match (all remaining special rows
	// are non-overridable denials, including service anycast / deprecated /
	// documentation / benchmark / IETF protocol assignments).
	if matched, ok := matchIANA(addr); ok {
		return deny(outbound.DenyIANASpecialPurpose, matched.Prefix)
	}

	// 10. IPv6 outside 2000::/3 is denied by default (allow-with-denials).
	if addr.Is6() && !pfxGlobalV6.Contains(addr) {
		return deny(outbound.DenyIPv6NonGlobalUnicast, netip.Prefix{})
	}

	return outbound.AddressDecision{
		Allowed:     true,
		Reason:      outbound.AllowGlobalUnicast,
		WasMappedV4: wasMappedV4,
	}, nil
}

func (p *Policy) evaluateLabExemption(
	ctx context.Context,
	req outbound.AddressCheckRequest,
	addr netip.Addr,
	wasMappedV4 bool,
	requireExplicitPort bool,
	fallbackReason outbound.DenyReason,
	fallbackPfx netip.Prefix,
) (outbound.AddressDecision, error) {
	deny := func(reason outbound.DenyReason) (outbound.AddressDecision, error) {
		return outbound.AddressDecision{
			Allowed:       false,
			Reason:        reason,
			MatchedPrefix: fallbackPfx,
			WasMappedV4:   wasMappedV4,
		}, nil
	}
	if p.labAuthorizer == nil {
		return deny(outbound.DenyLabAuthorityUnavailable)
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	grant, ok, err := p.labAuthorizer.AuthorizeInitialTarget(ctx, outbound.LabCheckRequest{
		ProgramID:     req.ProgramID,
		AssessmentID:  req.AssessmentID,
		CanonicalHost: req.CanonicalHost,
		Addr:          addr,
		Port:          req.Port,
		WasLiteralIP:  req.WasLiteralIP,
		Now:           now,
	})
	if err != nil {
		return deny(outbound.DenyLabAuthorityUnavailable)
	}
	if !ok {
		return deny(fallbackReason)
	}
	if grant.ID == "" || grant.ProgramID != req.ProgramID || grant.AssessmentID != req.AssessmentID {
		return deny(outbound.DenyLabExemptionNotApplicable)
	}
	if grant.RevokedAt != nil && !grant.RevokedAt.After(now) {
		return deny(outbound.DenyLabExpiredOrRevoked)
	}
	if grant.ExpiresAt.IsZero() || !now.Before(grant.ExpiresAt) {
		return deny(outbound.DenyLabExpiredOrRevoked)
	}
	if !grant.PermittedRange.IsValid() {
		return deny(outbound.DenyLabExemptionNotApplicable)
	}
	pfx := grant.PermittedRange.Masked()
	// Enforce CIDR minimum floor (D-38, D-47, D-87): /24 IPv4, /48 IPv6.
	if pfx.Addr().Is4() && pfx.Bits() < scope.MinPrefixLenV4 {
		return deny(outbound.DenyLabRangeTooBroad)
	}
	if pfx.Addr().Is6() && pfx.Bits() < scope.MinPrefixLenV6 {
		return deny(outbound.DenyLabRangeTooBroad)
	}
	if !pfx.Contains(addr) {
		return deny(outbound.DenyLabExemptionNotApplicable)
	}
	// A public/non-lab hostname resolving into an IP/CIDR lab range does NOT
	// inherit the lab exemption (D-32, D-47).
	if !req.WasLiteralIP {
		if grant.Kind != outbound.LabKindHostname || grant.Hostname == "" || grant.Hostname != req.CanonicalHost {
			return deny(outbound.DenyLabHostnameMismatch)
		}
	}
	// Loopback and local-interface labs MUST list explicit ports (D-47).
	if requireExplicitPort {
		if len(grant.AllowedPorts) == 0 || !slices.Contains(grant.AllowedPorts, req.Port) {
			return deny(outbound.DenyLabPortNotAllowed)
		}
	} else if len(grant.AllowedPorts) > 0 && !slices.Contains(grant.AllowedPorts, req.Port) {
		return deny(outbound.DenyLabPortNotAllowed)
	}

	return outbound.AddressDecision{
		Allowed:       true,
		Reason:        outbound.AllowLabExemption,
		MatchedPrefix: pfx,
		WasMappedV4:   wasMappedV4,
		LabGrantID:    grant.ID,
	}, nil
}

func classifyLabEligible(addr netip.Addr, isLocalIface bool) (outbound.DenyReason, netip.Prefix, bool) {
	if addr.Is4() {
		switch {
		case pfxLoopbackV4.Contains(addr):
			return outbound.DenyLoopback, pfxLoopbackV4, true
		case pfxPrivate10.Contains(addr):
			return outbound.DenyPrivate, pfxPrivate10, true
		case pfxPrivate172.Contains(addr):
			return outbound.DenyPrivate, pfxPrivate172, true
		case pfxPrivate192.Contains(addr):
			return outbound.DenyPrivate, pfxPrivate192, true
		case pfxCGNAT.Contains(addr):
			return outbound.DenySharedAddress, pfxCGNAT, true
		}
	} else {
		switch {
		case pfxLoopbackV6.Contains(addr):
			return outbound.DenyLoopback, pfxLoopbackV6, true
		case pfxULA.Contains(addr):
			return outbound.DenyUniqueLocal, pfxULA, true
		}
	}
	if isLocalIface {
		return outbound.DenyLocalInterface, netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return "", netip.Prefix{}, false
}

func matchIANA(addr netip.Addr) (IANAEntry, bool) {
	entries := ianaV6Entries
	if addr.Is4() {
		entries = ianaV4Entries
	}
	// Entries are pre-sorted longest-prefix-first, so the first match is the
	// longest-prefix match.
	for _, e := range entries {
		if e.Prefix.Contains(addr) {
			return e, true
		}
	}
	return IANAEntry{}, false
}

func isLocalInterfaceAddr(addr netip.Addr, localIfaces []netip.Addr) bool {
	for _, la := range localIfaces {
		if la.IsValid() && la.Unmap() == addr {
			return true
		}
	}
	return false
}

func matchesOwnEndpoint(addr netip.Addr, port uint16, endpoints []outbound.OwnEndpoint, isLocalIface, isLoopback bool) bool {
	for _, ep := range endpoints {
		if ep.Port != 0 && ep.Port != port {
			continue
		}
		if ep.Wildcard || (ep.Addr.IsValid() && ep.Addr.IsUnspecified()) {
			// Wildcard bind protects all local interface addresses and loopback
			// across IPv4 and IPv6 on that port (D-54).
			if isLocalIface || isLoopback {
				return true
			}
			continue
		}
		if ep.Addr.IsValid() && ep.Addr.Unmap() == addr {
			return true
		}
	}
	return false
}

func defaultLocalInterfaceAddrs() ([]netip.Addr, error) {
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ifaces))
	for _, a := range ifaces {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil {
			continue
		}
		if parsed, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, parsed.Unmap())
		}
	}
	return out, nil
}
