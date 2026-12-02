package outbound

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// Sentinel errors returned by egress ports. Callers treat any error as deny
// (fail closed, D-39, D-54, D-89).
var (
	ErrAddressPolicyUnavailable = errors.New("address policy unavailable")
	ErrLabAuthorityUnavailable  = errors.New("lab authority unavailable")
	ErrOwnEndpointsIncomplete   = errors.New("application-owned endpoint set incomplete")
	ErrEgressDenied             = errors.New("egress denied")
	ErrScopeDenied              = errors.New("scope denied")
)

// TargetOrigin records why an address is being evaluated. Only
// OriginInitialTarget may qualify for a lab exemption (D-32, D-47).
type TargetOrigin string

const (
	OriginInitialTarget  TargetOrigin = "initial_target"
	OriginRedirect       TargetOrigin = "redirect"
	OriginValidation     TargetOrigin = "validation"
	OriginAssetPromotion TargetOrigin = "asset_promotion"
)

// DenyReason is a stable machine-readable reason for an address verdict.
type DenyReason string

const (
	AllowGlobalUnicast             DenyReason = "allow_global_unicast"
	AllowLabExemption              DenyReason = "allow_lab_exemption"
	DenyInvalidAddress             DenyReason = "deny_invalid_address"
	DenyEmbeddedIPv4SIIT           DenyReason = "deny_embedded_ipv4_siit"
	DenyEmbeddedIPv4Compat         DenyReason = "deny_embedded_ipv4_compat"
	DenyEmbeddedIPv4Tunnel         DenyReason = "deny_embedded_ipv4_tunnel"
	DenyCloudMetadata              DenyReason = "deny_cloud_metadata"
	DenyOwnEndpointsIncomplete     DenyReason = "deny_own_endpoints_incomplete"
	DenyApplicationOwnedEndpoint   DenyReason = "deny_application_owned_endpoint"
	DenyUnspecified                DenyReason = "deny_unspecified"
	DenyLinkLocal                  DenyReason = "deny_link_local"
	DenyMulticast                  DenyReason = "deny_multicast"
	DenyBroadcast                  DenyReason = "deny_broadcast"
	DenyReserved                   DenyReason = "deny_reserved"
	DenyIANASpecialPurpose         DenyReason = "deny_iana_special_purpose"
	DenyIPv6NonGlobalUnicast       DenyReason = "deny_ipv6_non_global_unicast"
	DenyLocalInterface             DenyReason = "deny_local_interface"
	DenyLoopback                   DenyReason = "deny_loopback"
	DenyPrivate                    DenyReason = "deny_private"
	DenySharedAddress              DenyReason = "deny_shared_address"
	DenyUniqueLocal                DenyReason = "deny_unique_local"
	DenyLabAuthorityUnavailable    DenyReason = "deny_lab_authority_unavailable"
	DenyLabExemptionNotApplicable  DenyReason = "deny_lab_exemption_not_applicable"
	DenyLabPortNotAllowed          DenyReason = "deny_lab_port_not_allowed"
	DenyLabExpiredOrRevoked        DenyReason = "deny_lab_expired_or_revoked"
	DenyLabRangeTooBroad           DenyReason = "deny_lab_range_too_broad"
	DenyLabHostnameMismatch        DenyReason = "deny_lab_hostname_mismatch"
)

// AddressCheckRequest is the input to the single shared AddressPolicy port
// consumed by M9, M17, M18, and M21 (D-89).
type AddressCheckRequest struct {
	ProgramID     string
	AssessmentID  string
	JobID         string
	Origin        TargetOrigin
	CanonicalHost string
	Addr          netip.Addr
	Port          uint16
	WasLiteralIP  bool
	Now           time.Time
}

// AddressDecision is the deterministic verdict of AddressPolicy.Evaluate.
type AddressDecision struct {
	Allowed       bool
	Reason        DenyReason
	MatchedPrefix netip.Prefix
	WasMappedV4   bool
	LabGrantID    string
}

// AddressPolicy is the single authoritative address policy port (D-89).
type AddressPolicy interface {
	Evaluate(ctx context.Context, req AddressCheckRequest) (AddressDecision, error)
}

// LabKind identifies how a registered lab target was declared (D-47).
type LabKind string

const (
	LabKindIP       LabKind = "ip"
	LabKindCIDR     LabKind = "cidr"
	LabKindHostname LabKind = "hostname"
)

// LabGrant is an authoritative lab exemption returned by LabAuthorizer (M17).
type LabGrant struct {
	ID             string
	ProgramID      string
	AssessmentID   string
	Kind           LabKind
	Hostname       string
	PermittedRange netip.Prefix
	AllowedPorts   []uint16
	ExpiresAt      time.Time
	RevokedAt      *time.Time
}

// LabCheckRequest asks whether the operation's own initial target is covered by
// an active lab registration.
type LabCheckRequest struct {
	ProgramID     string
	AssessmentID  string
	CanonicalHost string
	Addr          netip.Addr
	Port          uint16
	WasLiteralIP  bool
	Now           time.Time
}

// LabAuthorizer is the M17 consumer-owned port. Until M17 is implemented,
// unavailable.LabAuthorizer fails closed.
type LabAuthorizer interface {
	AuthorizeInitialTarget(ctx context.Context, req LabCheckRequest) (LabGrant, bool, error)
}

// OwnEndpoint describes one listener owned by MORN1NGST4R or its local runtime
// dependencies (API, web, PostgreSQL, per-job proxies, local model endpoints,
// D-54).
type OwnEndpoint struct {
	Addr     netip.Addr
	Port     uint16
	Wildcard bool
	Label    string
}

// OwnEndpointSnapshot is the complete set of application-owned endpoints.
// Complete must be true; otherwise AddressPolicy fails closed for all targets.
type OwnEndpointSnapshot struct {
	Complete  bool
	Endpoints []OwnEndpoint
}

// OwnEndpointProvider supplies the current D-54 application-owned endpoint set.
type OwnEndpointProvider interface {
	Snapshot(ctx context.Context) (OwnEndpointSnapshot, error)
}

// DNSResolver resolves a canonical hostname once to all A and AAAA addresses.
type DNSResolver interface {
	LookupNetIP(ctx context.Context, host string) ([]netip.Addr, error)
}

// ScopeCheckRequest is passed to ScopeChecker before any dial or redirect hop.
type ScopeCheckRequest struct {
	ProgramID    string
	AssessmentID string
	JobID        string
	Origin       TargetOrigin
	Scheme       string
	Host         string
	Port         uint16
}

// ScopeChecker re-evaluates whether a target host/port is in scope.
type ScopeChecker interface {
	Check(ctx context.Context, req ScopeCheckRequest) error
}

// EgressEvent records a security-relevant egress decision for auditability.
type EgressEvent struct {
	JobID        string
	ProgramID    string
	AssessmentID string
	Origin       TargetOrigin
	EventType    string
	Host         string
	Port         uint16
	Addr         string
	Allowed      bool
	Reason       string
	Detail       string
}

// EgressAuditSink receives egress decisions (denials, Host-header overrides,
// revocations, and allowed hops).
type EgressAuditSink interface {
	RecordEgress(ctx context.Context, ev EgressEvent) error
}

// JobEgressHandle is the per-job proxy lifecycle contract exposed to M8/M10.
type JobEgressHandle interface {
	SocketPath() string
	Revoke(reason string) error
	Close() error
}
