package egressclient

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/scope"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// ParsedTarget is a strictly canonicalized HTTP(S) target.
type ParsedTarget struct {
	Scheme       string
	Host         string
	Port         uint16
	WasLiteralIP bool
	LiteralAddr  netip.Addr
	URL          *url.URL
}

// ParseHTTPURL validates and canonicalizes a raw HTTP or HTTPS URL.
// It fails closed on backslashes, userinfo, control bytes, non-http(s) schemes,
// numeric IP shorthand (octal/hex/decimal/shortened), invalid ports, or
// non-canonical hosts (reusing M1 domain/scope parsers).
func ParseHTTPURL(raw string) (ParsedTarget, error) {
	if raw == "" {
		return ParsedTarget{}, fmt.Errorf("%w: empty url", outbound.ErrEgressDenied)
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' || c <= 0x20 || c == 0x7f {
			return ParsedTarget{}, fmt.Errorf("%w: forbidden character in url", outbound.ErrEgressDenied)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ParsedTarget{}, fmt.Errorf("%w: malformed url: %v", outbound.ErrEgressDenied, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ParsedTarget{}, fmt.Errorf("%w: disallowed scheme %q", outbound.ErrEgressDenied, u.Scheme)
	}
	if u.User != nil {
		return ParsedTarget{}, fmt.Errorf("%w: userinfo in url is forbidden", outbound.ErrEgressDenied)
	}
	if u.Host == "" {
		return ParsedTarget{}, fmt.Errorf("%w: missing authority", outbound.ErrEgressDenied)
	}

	host, port, wasIP, addr, err := ParseAuthority(u.Host, defaultPort(scheme))
	if err != nil {
		return ParsedTarget{}, err
	}

	u.Scheme = scheme
	u.Fragment = ""
	return ParsedTarget{
		Scheme:       scheme,
		Host:         host,
		Port:         port,
		WasLiteralIP: wasIP,
		LiteralAddr:  addr,
		URL:          u,
	}, nil
}

// ParseAuthority strictly parses host[:port] using M1 scope.ParseAddr and
// scope.ParseHost so numeric shorthand and ambiguous spellings are refused.
func ParseAuthority(authority string, fallbackPort uint16) (host string, port uint16, wasIP bool, addr netip.Addr, err error) {
	if authority == "" {
		return "", 0, false, netip.Addr{}, fmt.Errorf("%w: empty authority", outbound.ErrEgressDenied)
	}
	for i := 0; i < len(authority); i++ {
		c := authority[i]
		if c == '\\' || c == '@' || c <= 0x20 || c == 0x7f {
			return "", 0, false, netip.Addr{}, fmt.Errorf("%w: forbidden byte in authority", outbound.ErrEgressDenied)
		}
	}

	rawHost := authority
	rawPort := ""
	if strings.HasPrefix(authority, "[") {
		h, p, splitErr := net.SplitHostPort(authority)
		if splitErr == nil {
			rawHost, rawPort = h, p
		} else if strings.HasSuffix(authority, "]") {
			rawHost = authority[1 : len(authority)-1]
		} else {
			return "", 0, false, netip.Addr{}, fmt.Errorf("%w: invalid bracketed host", outbound.ErrEgressDenied)
		}
	} else if strings.Count(authority, ":") == 1 {
		h, p, splitErr := net.SplitHostPort(authority)
		if splitErr != nil {
			return "", 0, false, netip.Addr{}, fmt.Errorf("%w: invalid host:port", outbound.ErrEgressDenied)
		}
		rawHost, rawPort = h, p
	} else if strings.Contains(authority, ":") {
		return "", 0, false, netip.Addr{}, fmt.Errorf("%w: unbracketed ipv6 authority", outbound.ErrEgressDenied)
	}

	if rawPort == "" {
		if fallbackPort == 0 {
			return "", 0, false, netip.Addr{}, fmt.Errorf("%w: missing port", outbound.ErrEgressDenied)
		}
		port = fallbackPort
	} else {
		pNum, pErr := strconv.Atoi(rawPort)
		if pErr != nil || pNum < 1 || pNum > 65535 || strconv.Itoa(pNum) != rawPort {
			return "", 0, false, netip.Addr{}, fmt.Errorf("%w: invalid port %q", outbound.ErrEgressDenied, rawPort)
		}
		port = uint16(pNum)
	}

	if parsedAddr, aErr := scope.ParseAddr(rawHost); aErr == nil {
		return parsedAddr.String(), port, true, parsedAddr, nil
	}
	parsedHost, hErr := scope.ParseHost(rawHost)
	if hErr != nil {
		return "", 0, false, netip.Addr{}, fmt.Errorf("%w: ambiguous host: %v", outbound.ErrEgressDenied, hErr)
	}
	return string(parsedHost), port, false, netip.Addr{}, nil
}

func defaultPort(scheme string) uint16 {
	if scheme == "https" {
		return 443
	}
	return 80
}
