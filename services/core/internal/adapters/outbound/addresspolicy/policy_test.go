package addresspolicy_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/addresspolicy"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

type staticOwnEndpoints struct {
	snap outbound.OwnEndpointSnapshot
	err  error
}

func (s staticOwnEndpoints) Snapshot(context.Context) (outbound.OwnEndpointSnapshot, error) {
	return s.snap, s.err
}

type staticLabAuth struct {
	grant outbound.LabGrant
	ok    bool
	err   error
}

func (s staticLabAuth) AuthorizeInitialTarget(context.Context, outbound.LabCheckRequest) (outbound.LabGrant, bool, error) {
	return s.grant, s.ok, s.err
}

func newTestPolicy(t *testing.T, own outbound.OwnEndpointProvider, lab outbound.LabAuthorizer, localIfaces []netip.Addr) *addresspolicy.Policy {
	t.Helper()
	return addresspolicy.New(addresspolicy.Config{
		OwnEndpoints:  own,
		LabAuthorizer: lab,
		LocalInterfaceAddrs: func() ([]netip.Addr, error) {
			return localIfaces, nil
		},
	})
}

func completeOwn(eps ...outbound.OwnEndpoint) outbound.OwnEndpointProvider {
	return staticOwnEndpoints{snap: outbound.OwnEndpointSnapshot{Complete: true, Endpoints: eps}}
}

func failClosedLabAuth() outbound.LabAuthorizer {
	return staticLabAuth{err: outbound.ErrLabAuthorityUnavailable}
}

func TestAddressPolicyDeniesAllSpecialPurposeAndEmbeddedClasses(t *testing.T) {
	p := newTestPolicy(t, completeOwn(), failClosedLabAuth(), nil)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	denied := []struct {
		name string
		addr netip.Addr
	}{
		{"invalid_zero", netip.Addr{}},
		{"unspecified_v4", netip.MustParseAddr("0.0.0.0")},
		{"this_network_v4", netip.MustParseAddr("0.1.2.3")},
		{"rfc1918_10", netip.MustParseAddr("10.0.0.1")},
		{"rfc1918_172", netip.MustParseAddr("172.16.0.1")},
		{"rfc1918_192", netip.MustParseAddr("192.168.1.1")},
		{"cgnat", netip.MustParseAddr("100.64.0.1")},
		{"loopback_v4", netip.MustParseAddr("127.0.0.1")},
		{"link_local_v4", netip.MustParseAddr("169.254.1.1")},
		{"ietf_proto_v4", netip.MustParseAddr("192.0.0.1")},
		{"pcp_anycast_true_still_denied", netip.MustParseAddr("192.0.0.9")},
		{"nat64_disc_v4", netip.MustParseAddr("192.0.0.170")},
		{"testnet1", netip.MustParseAddr("192.0.2.1")},
		{"as112_v4_true_still_denied", netip.MustParseAddr("192.31.196.1")},
		{"deprecated_6to4_relay", netip.MustParseAddr("192.88.99.1")},
		{"benchmark_v4", netip.MustParseAddr("198.18.0.1")},
		{"testnet2", netip.MustParseAddr("198.51.100.1")},
		{"testnet3", netip.MustParseAddr("203.0.113.1")},
		{"multicast_v4", netip.MustParseAddr("224.0.0.1")},
		{"multicast_v4_high", netip.MustParseAddr("239.255.255.250")},
		{"reserved_v4", netip.MustParseAddr("240.0.0.1")},
		{"broadcast_v4", netip.MustParseAddr("255.255.255.255")},
		{"unspecified_v6", netip.MustParseAddr("::")},
		{"loopback_v6", netip.MustParseAddr("::1")},
		{"ipv4_compat_v6", netip.MustParseAddr("::1.2.3.4")},
		{"ipv4_mapped_loopback", netip.MustParseAddr("::ffff:127.0.0.1")},
		{"ipv4_mapped_private", netip.MustParseAddr("::ffff:10.0.0.1")},
		{"ipv4_mapped_metadata", netip.MustParseAddr("::ffff:169.254.169.254")},
		{"siit_v4_translated_d88", netip.MustParseAddr("::ffff:0:1.2.3.4")},
		{"nat64_wellknown_loopback", netip.MustParseAddr("64:ff9b::7f00:1")},
		{"nat64_local", netip.MustParseAddr("64:ff9b:1::1")},
		{"discard_v6", netip.MustParseAddr("100::1")},
		{"teredo", netip.MustParseAddr("2001:0:4136:e378:8000:63bf:3fff:fdd2")},
		{"pcp_anycast_v6_true_still_denied", netip.MustParseAddr("2001:1::1")},
		{"doc_v6", netip.MustParseAddr("2001:db8::1")},
		{"6to4_loopback", netip.MustParseAddr("2002:7f00:1::1")},
		{"doc_v6_3fff", netip.MustParseAddr("3fff::1")},
		{"srv6_5f00", netip.MustParseAddr("5f00::1")},
		{"ula_v6", netip.MustParseAddr("fc00::1")},
		{"ula_fd", netip.MustParseAddr("fd12:3456:789a::1")},
		{"link_local_v6", netip.MustParseAddr("fe80::1")},
		{"link_local_v6_zoned", netip.MustParseAddr("fe80::1%eth0")},
		{"multicast_v6", netip.MustParseAddr("ff02::1")},
		{"non_2000_3_v6_0000", netip.MustParseAddr("0100::1")},
		{"non_2000_3_v6_4000", netip.MustParseAddr("4000::1")},
		{"non_2000_3_v6_6000", netip.MustParseAddr("6000::1")},
		{"non_2000_3_v6_8000", netip.MustParseAddr("8000::1")},
		{"non_2000_3_v6_a000", netip.MustParseAddr("a000::1")},
		{"non_2000_3_v6_c000", netip.MustParseAddr("c000::1")},
		{"non_2000_3_v6_e000", netip.MustParseAddr("e000::1")},
	}

	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			dec, err := p.Evaluate(context.Background(), outbound.AddressCheckRequest{
				ProgramID:    "p1",
				AssessmentID: "a1",
				Origin:       outbound.OriginInitialTarget,
				Addr:         tc.addr,
				Port:         443,
				Now:          now,
			})
			if err != nil {
				t.Fatalf("Evaluate unexpected error: %v", err)
			}
			if dec.Allowed {
				t.Fatalf("Evaluate(%s) = Allowed (reason=%s), want Denied", tc.addr, dec.Reason)
			}
		})
	}

	// Verify positive path: valid global unicast IPv4 and IPv6 are allowed.
	for _, allowed := range []netip.Addr{
		netip.MustParseAddr("93.184.216.34"),
		netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946"),
	} {
		dec, err := p.Evaluate(context.Background(), outbound.AddressCheckRequest{
			ProgramID:    "p1",
			AssessmentID: "a1",
			Origin:       outbound.OriginInitialTarget,
			Addr:         allowed,
			Port:         443,
			Now:          now,
		})
		if err != nil {
			t.Fatalf("Evaluate(%s) error: %v", allowed, err)
		}
		if !dec.Allowed || dec.Reason != outbound.AllowGlobalUnicast {
			t.Fatalf("Evaluate(%s) = (%v, %s), want (true, %s)", allowed, dec.Allowed, dec.Reason, outbound.AllowGlobalUnicast)
		}
	}
}

func TestAddressPolicyDeniesAllFiveD72CloudMetadataEvenWithLabGrant(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		addr   netip.Addr
		prefix netip.Prefix
	}{
		{netip.MustParseAddr("169.254.169.254"), netip.MustParsePrefix("169.254.169.0/24")},
		{netip.MustParseAddr("fd00:ec2::254"), netip.MustParsePrefix("fd00:ec2::/48")},
		{netip.MustParseAddr("168.63.129.16"), netip.MustParsePrefix("168.63.129.0/24")},
		{netip.MustParseAddr("fd20:ce::254"), netip.MustParsePrefix("fd20:ce::/48")},
		{netip.MustParseAddr("100.100.100.200"), netip.MustParsePrefix("100.100.100.0/24")},
	}
	for _, tc := range cases {
		grant := outbound.LabGrant{
			ID:             "lab-1",
			ProgramID:      "p1",
			AssessmentID:   "a1",
			Kind:           outbound.LabKindCIDR,
			PermittedRange: tc.prefix,
			AllowedPorts:   []uint16{80, 443},
			ExpiresAt:      now.Add(time.Hour),
		}
		p := newTestPolicy(t, completeOwn(), staticLabAuth{grant: grant, ok: true}, nil)
		dec, err := p.Evaluate(context.Background(), outbound.AddressCheckRequest{
			ProgramID:    "p1",
			AssessmentID: "a1",
			Origin:       outbound.OriginInitialTarget,
			Addr:         tc.addr,
			Port:         80,
			WasLiteralIP: true,
			Now:          now,
		})
		if err != nil {
			t.Fatalf("Evaluate(%s) error: %v", tc.addr, err)
		}
		if dec.Allowed || dec.Reason != outbound.DenyCloudMetadata {
			t.Fatalf("Evaluate(%s) = (%v, %s), want (false, %s)", tc.addr, dec.Allowed, dec.Reason, outbound.DenyCloudMetadata)
		}
	}
}

func TestAddressPolicyProtectsD54OwnEndpointsAndWildcardBinds(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	localIP := netip.MustParseAddr("192.168.50.10")
	publicHostIP := netip.MustParseAddr("93.184.216.34")

	// 1. Incomplete own-endpoint snapshot fails closed for ALL addresses, even public.
	pIncomplete := newTestPolicy(t, staticOwnEndpoints{snap: outbound.OwnEndpointSnapshot{Complete: false}}, failClosedLabAuth(), nil)
	dec, err := pIncomplete.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginInitialTarget,
		Addr: publicHostIP, Port: 443, Now: now,
	})
	if err != nil || dec.Allowed || dec.Reason != outbound.DenyOwnEndpointsIncomplete {
		t.Fatalf("incomplete own endpoints: got (%v, %s, %v), want deny %s", dec.Allowed, dec.Reason, err, outbound.DenyOwnEndpointsIncomplete)
	}

	// 2. Nil or erroring own-endpoint provider fails closed.
	pErr := newTestPolicy(t, staticOwnEndpoints{err: errors.New("boom")}, failClosedLabAuth(), nil)
	dec, err = pErr.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginInitialTarget,
		Addr: publicHostIP, Port: 443, Now: now,
	})
	if err != nil || dec.Allowed || dec.Reason != outbound.DenyOwnEndpointsIncomplete {
		t.Fatalf("erroring own endpoints: got (%v, %s, %v), want deny %s", dec.Allowed, dec.Reason, err, outbound.DenyOwnEndpointsIncomplete)
	}

	// 3. Wildcard bind 0.0.0.0:8080 protects local interface IP on port 8080 even with lab grant.
	labGrant := outbound.LabGrant{
		ID: "lab-own", ProgramID: "p1", AssessmentID: "a1",
		Kind: outbound.LabKindCIDR, PermittedRange: netip.MustParsePrefix("192.168.50.0/24"),
		AllowedPorts: []uint16{8080, 9090}, ExpiresAt: now.Add(time.Hour),
	}
	own := completeOwn(outbound.OwnEndpoint{Addr: netip.MustParseAddr("0.0.0.0"), Port: 8080, Wildcard: true, Label: "api"})
	p := newTestPolicy(t, own, staticLabAuth{grant: labGrant, ok: true}, []netip.Addr{localIP})

	dec, err = p.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginInitialTarget,
		Addr: localIP, Port: 8080, WasLiteralIP: true, Now: now,
	})
	if err != nil || dec.Allowed || dec.Reason != outbound.DenyApplicationOwnedEndpoint {
		t.Fatalf("wildcard own endpoint: got (%v, %s, %v), want deny %s", dec.Allowed, dec.Reason, err, outbound.DenyApplicationOwnedEndpoint)
	}

	// Non-owned port 9090 on the same lab IP IS allowed with the valid lab grant.
	dec, err = p.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginInitialTarget,
		Addr: localIP, Port: 9090, WasLiteralIP: true, Now: now,
	})
	if err != nil || !dec.Allowed || dec.Reason != outbound.AllowLabExemption {
		t.Fatalf("non-owned lab port: got (%v, %s, %v), want allow %s", dec.Allowed, dec.Reason, err, outbound.AllowLabExemption)
	}
}

func TestAddressPolicyLabExemptionBoundaries(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	loopbackGrant := outbound.LabGrant{
		ID: "lab-lo", ProgramID: "p1", AssessmentID: "a1",
		Kind: outbound.LabKindIP, PermittedRange: netip.MustParsePrefix("127.0.0.1/32"),
		AllowedPorts: []uint16{18080}, ExpiresAt: now.Add(time.Hour),
	}
	p := newTestPolicy(t, completeOwn(), staticLabAuth{grant: loopbackGrant, ok: true}, nil)

	// 1. Initial target loopback on allowed port -> ALLOW.
	dec, err := p.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginInitialTarget,
		Addr: netip.MustParseAddr("127.0.0.1"), Port: 18080, WasLiteralIP: true, Now: now,
	})
	if err != nil || !dec.Allowed || dec.LabGrantID != "lab-lo" {
		t.Fatalf("valid loopback lab: got (%v, %s, %q, %v)", dec.Allowed, dec.Reason, dec.LabGrantID, err)
	}

	// 2. Loopback on unlisted port -> DENY.
	dec, _ = p.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginInitialTarget,
		Addr: netip.MustParseAddr("127.0.0.1"), Port: 80, WasLiteralIP: true, Now: now,
	})
	if dec.Allowed || dec.Reason != outbound.DenyLabPortNotAllowed {
		t.Fatalf("unlisted loopback port: got (%v, %s), want deny %s", dec.Allowed, dec.Reason, outbound.DenyLabPortNotAllowed)
	}

	// 3. Redirect into lab target -> DENY (D-32/D-47).
	dec, _ = p.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginRedirect,
		Addr: netip.MustParseAddr("127.0.0.1"), Port: 18080, WasLiteralIP: true, Now: now,
	})
	if dec.Allowed {
		t.Fatalf("redirect into lab target must be denied, got Allowed")
	}

	// 4. Public hostname resolving into IP/CIDR lab range -> DENY (must not inherit).
	dec, _ = p.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginInitialTarget,
		CanonicalHost: "evil.example", Addr: netip.MustParseAddr("127.0.0.1"), Port: 18080, WasLiteralIP: false, Now: now,
	})
	if dec.Allowed || dec.Reason != outbound.DenyLabHostnameMismatch {
		t.Fatalf("public hostname resolving to IP lab: got (%v, %s), want deny %s", dec.Allowed, dec.Reason, outbound.DenyLabHostnameMismatch)
	}

	// 5. Expired lab grant -> DENY.
	expiredGrant := loopbackGrant
	expiredGrant.ExpiresAt = now.Add(-time.Second)
	pExp := newTestPolicy(t, completeOwn(), staticLabAuth{grant: expiredGrant, ok: true}, nil)
	dec, _ = pExp.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginInitialTarget,
		Addr: netip.MustParseAddr("127.0.0.1"), Port: 18080, WasLiteralIP: true, Now: now,
	})
	if dec.Allowed || dec.Reason != outbound.DenyLabExpiredOrRevoked {
		t.Fatalf("expired lab grant: got (%v, %s), want deny %s", dec.Allowed, dec.Reason, outbound.DenyLabExpiredOrRevoked)
	}

	// 6. CIDR below minimum (/16 IPv4) -> DENY.
	broadGrant := outbound.LabGrant{
		ID: "lab-broad", ProgramID: "p1", AssessmentID: "a1",
		Kind: outbound.LabKindCIDR, PermittedRange: netip.MustParsePrefix("10.0.0.0/16"),
		ExpiresAt: now.Add(time.Hour),
	}
	pBroad := newTestPolicy(t, completeOwn(), staticLabAuth{grant: broadGrant, ok: true}, nil)
	dec, _ = pBroad.Evaluate(context.Background(), outbound.AddressCheckRequest{
		ProgramID: "p1", AssessmentID: "a1", Origin: outbound.OriginInitialTarget,
		Addr: netip.MustParseAddr("10.0.1.5"), Port: 80, WasLiteralIP: true, Now: now,
	})
	if dec.Allowed || dec.Reason != outbound.DenyLabRangeTooBroad {
		t.Fatalf("too-broad CIDR lab grant: got (%v, %s), want deny %s", dec.Allowed, dec.Reason, outbound.DenyLabRangeTooBroad)
	}
}
