// Package tools implements the M10 Tool Adapter Framework: reviewed tool
// manifests, per-parameter validation, option-injection guards, secret
// delivery hygiene, exact-bytes binary verification, strict bounded JSONL
// parsing, and pre-launch E3 authorization checks (S1.4, S1.5, D-43, D-44,
// D-52, TD-M2-03 Part B, TD-M2-04, TD-M2-10).
package tools

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/domain/operation"
)

var (
	ErrInvalidManifest       = errors.New("tools: invalid manifest")
	ErrUnknownTool           = errors.New("tools: unknown tool")
	ErrUnknownOperation      = errors.New("tools: unknown operation")
	ErrManifestDigestChanged = errors.New("tools: manifest digest mismatch")
	ErrCategoryMismatch      = errors.New("tools: operation category disagrees with manifest")
	ErrUndeclaredDestination = errors.New("tools: undeclared destination")
	ErrSecretDeliveryBlocked = errors.New("tools: secret delivery is not verified for this tool")
)

// SecretDeliveryMode describes how a tool receives secrets (D-52, S1.4 rule 3).
// Secrets are never delivered in argv, environment variables, or stdin.
type SecretDeliveryMode string

const (
	SecretDeliveryNone          SecretDeliveryMode = "none"
	SecretDeliveryProtectedFile SecretDeliveryMode = "protected_file"
)

// ParameterType defines the closed set of parameter types allowed in S1.4 rule 1.
type ParameterType string

const (
	ParamHost     ParameterType = "host"
	ParamPort     ParameterType = "port"
	ParamEnum     ParameterType = "enum"
	ParamIntRange ParameterType = "int_range"
	ParamJobPath  ParameterType = "job_path"
	ParamPinnedID ParameterType = "pinned_id"
)

// ParameterSpec defines strict schema validation for one parameter.
type ParameterSpec struct {
	Type     ParameterType `json:"type"`
	Flag     string        `json:"flag"` // Fixed flag owned by adapter/manifest (e.g. "-d"); empty only for positional.
	Required bool          `json:"required,omitempty"`
	Enum     []string      `json:"enum,omitempty"`      // For ParamEnum
	AllowIDs []string      `json:"allow_ids,omitempty"` // For ParamPinnedID (pinned allow-list)
	Min      int           `json:"min,omitempty"`       // For ParamIntRange
	Max      int           `json:"max,omitempty"`       // For ParamIntRange
}

// DestinationPolicy declares every destination class a tool may contact (S1.5, D-44, TD-M2-03 Part B).
type DestinationPolicy struct {
	Declared           bool     `json:"declared"`
	TargetAllowed      bool     `json:"target_allowed"`
	PassiveSources     []string `json:"passive_sources,omitempty"`
	UpdateServers      []string `json:"update_servers,omitempty"`
	TemplateSources    []string `json:"template_sources,omitempty"`
	CallbackServices   []string `json:"callback_services,omitempty"`
	TelemetryEndpoints []string `json:"telemetry_endpoints,omitempty"`
}

// OperationSpec defines one reviewed operation supported by a tool manifest.
type OperationSpec struct {
	Kind         string                   `json:"kind"`
	Category     operation.Category       `json:"category"` // Authoritative source (TD-M2-04, T-22)
	FixedFlags   []string                 `json:"fixed_flags,omitempty"`
	Parameters   map[string]ParameterSpec `json:"parameters,omitempty"`
	Idempotent   bool                     `json:"idempotent"`
	NeedsSecrets bool                     `json:"needs_secrets,omitempty"`
}

// Manifest is the repository-reviewed capability and security manifest for one tool.
type Manifest struct {
	ToolKey                       string                   `json:"tool_key"`
	Version                       string                   `json:"version"`
	Source                        string                   `json:"source"`
	BinaryPath                    string                   `json:"binary_path"`
	BinarySHA256                  string                   `json:"binary_sha256"`
	StaticallyLinked              bool                     `json:"statically_linked"`
	RuntimeTreeSHA256             string                   `json:"runtime_tree_sha256,omitempty"`
	SupportsDoubleDash            bool                     `json:"supports_double_dash"`
	UpdateCheckDisabled           bool                     `json:"update_check_disabled"`
	TelemetryDisabled             bool                     `json:"telemetry_disabled"`
	CallbackDisabled              bool                     `json:"callback_disabled"`
	SecretDelivery                SecretDeliveryMode       `json:"secret_delivery"`
	SandboxSecretDeliveryVerified bool                     `json:"sandbox_secret_delivery_verified"`
	SecretFlag                    string                   `json:"secret_flag,omitempty"` // Fixed flag pointing to the protected secret file path
	Destinations                  DestinationPolicy        `json:"destinations"`
	Operations                    map[string]OperationSpec `json:"operations"`
}

// Validate checks every fail-closed manifest invariant (S1.4, S1.5, D-43, D-44, D-52).
func (m Manifest) Validate() error {
	if strings.TrimSpace(m.ToolKey) == "" || strings.TrimSpace(m.Version) == "" || strings.TrimSpace(m.Source) == "" {
		return fmt.Errorf("%w: tool_key, version, and source are required", ErrInvalidManifest)
	}
	if !filepath.IsAbs(m.BinaryPath) || strings.Contains(m.BinaryPath, "\x00") {
		return fmt.Errorf("%w: binary_path must be an absolute path", ErrInvalidManifest)
	}
	if !isValidSHA256Hex(m.BinarySHA256) {
		return fmt.Errorf("%w: binary_sha256 must be 64 lowercase hex chars", ErrInvalidManifest)
	}
	if !m.StaticallyLinked && !isValidSHA256Hex(m.RuntimeTreeSHA256) {
		return fmt.Errorf("%w: non-static binary requires runtime_tree_sha256 pin", ErrInvalidManifest)
	}
	// S1.5 / D-44: destination classes must be explicitly declared; updates,
	// telemetry, and callbacks must be disabled by default.
	if !m.Destinations.Declared {
		return fmt.Errorf("%w: destinations declaration is required", ErrInvalidManifest)
	}
	if !m.UpdateCheckDisabled || !m.TelemetryDisabled || !m.CallbackDisabled {
		return fmt.Errorf("%w: update checks, telemetry, and callbacks must be disabled by default", ErrInvalidManifest)
	}
	if len(m.Destinations.UpdateServers) > 0 || len(m.Destinations.CallbackServices) > 0 || len(m.Destinations.TelemetryEndpoints) > 0 {
		return fmt.Errorf("%w: update, callback, and telemetry destinations are refused by default", ErrInvalidManifest)
	}
	for _, src := range m.Destinations.PassiveSources {
		if !isSafeHostToken(src) {
			return fmt.Errorf("%w: invalid passive source %q", ErrInvalidManifest, src)
		}
	}
	switch m.SecretDelivery {
	case SecretDeliveryNone:
	case SecretDeliveryProtectedFile:
		if strings.TrimSpace(m.SecretFlag) == "" {
			return fmt.Errorf("%w: protected_file secret delivery requires secret_flag", ErrInvalidManifest)
		}
	default:
		return fmt.Errorf("%w: unsupported secret_delivery %q", ErrInvalidManifest, m.SecretDelivery)
	}
	if len(m.Operations) == 0 {
		return fmt.Errorf("%w: at least one operation is required", ErrInvalidManifest)
	}
	for key, op := range m.Operations {
		if key == "" || op.Kind != key {
			return fmt.Errorf("%w: operation key %q must match kind %q", ErrInvalidManifest, key, op.Kind)
		}
		if operation.ClassOf(op.Category) == operation.ClassUnknown {
			return fmt.Errorf("%w: operation %q has unreviewed category", ErrInvalidManifest, key)
		}
		if op.NeedsSecrets && (m.SecretDelivery != SecretDeliveryProtectedFile || !m.SandboxSecretDeliveryVerified) {
			return fmt.Errorf("%w: operation %q requires verified protected_file secret delivery", ErrSecretDeliveryBlocked, key)
		}
		for pName, pSpec := range op.Parameters {
			if strings.TrimSpace(pName) == "" {
				return fmt.Errorf("%w: empty parameter name in operation %q", ErrInvalidManifest, key)
			}
			if isForbiddenHostHeaderParam(pName, pSpec.Flag) {
				return fmt.Errorf("%w: Host header override parameter %q is forbidden", ErrInvalidManifest, pName)
			}
			if err := validateParamSpec(pSpec); err != nil {
				return fmt.Errorf("%w: operation %q param %q: %v", ErrInvalidManifest, key, pName, err)
			}
		}
	}
	return nil
}

// Digest returns the deterministic SHA-256 digest of the canonical manifest JSON.
// Any change to the manifest changes Digest(), which in turn changes
// operation.Operation.Hash() (TD-M2-04).
func (m Manifest) Digest() ([32]byte, error) {
	if err := m.Validate(); err != nil {
		return [32]byte{}, err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: marshal: %v", ErrInvalidManifest, err)
	}
	return sha256.Sum256(raw), nil
}

// CheckDestination verifies that a non-target destination (or target) is
// declared by the manifest (S1.5, D-44, TD-M2-03 Part B).
func (m Manifest) CheckDestination(targetHost string, dest string) error {
	host := extractDestinationHost(dest)
	if host == "" {
		return fmt.Errorf("%w: malformed destination %q", ErrUndeclaredDestination, dest)
	}
	tHost := strings.ToLower(strings.TrimSpace(targetHost))
	if m.Destinations.TargetAllowed && tHost != "" && strings.EqualFold(host, tHost) {
		return nil
	}
	for _, allowed := range m.Destinations.PassiveSources {
		if strings.EqualFold(host, strings.TrimSpace(allowed)) {
			return nil
		}
	}
	return fmt.Errorf("%w: %q is not declared in manifest for %s", ErrUndeclaredDestination, dest, m.ToolKey)
}

// Registry holds reviewed tool manifests and constructs canonical operations
// whose category and manifest digest always come from the trusted manifest.
type Registry struct {
	manifests map[string]Manifest
	digests   map[string][32]byte
}

func cloneManifest(m Manifest) Manifest {
	m.Destinations.PassiveSources = slices.Clone(m.Destinations.PassiveSources)
	m.Destinations.UpdateServers = slices.Clone(m.Destinations.UpdateServers)
	m.Destinations.TemplateSources = slices.Clone(m.Destinations.TemplateSources)
	m.Destinations.CallbackServices = slices.Clone(m.Destinations.CallbackServices)
	m.Destinations.TelemetryEndpoints = slices.Clone(m.Destinations.TelemetryEndpoints)
	m.Operations = maps.Clone(m.Operations)
	for key, op := range m.Operations {
		op.FixedFlags = slices.Clone(op.FixedFlags)
		op.Parameters = maps.Clone(op.Parameters)
		for name, param := range op.Parameters {
			param.Enum = slices.Clone(param.Enum)
			param.AllowIDs = slices.Clone(param.AllowIDs)
			op.Parameters[name] = param
		}
		m.Operations[key] = op
	}
	return m
}

// NewRegistry validates and registers reviewed tool manifests fail-closed.
func NewRegistry(manifests ...Manifest) (*Registry, error) {
	r := &Registry{
		manifests: make(map[string]Manifest, len(manifests)),
		digests:   make(map[string][32]byte, len(manifests)),
	}
	for _, m := range manifests {
		m = cloneManifest(m)
		if _, dup := r.manifests[m.ToolKey]; dup {
			return nil, fmt.Errorf("%w: duplicate tool_key %q", ErrInvalidManifest, m.ToolKey)
		}
		dig, err := m.Digest()
		if err != nil {
			return nil, err
		}
		r.manifests[m.ToolKey] = m
		r.digests[m.ToolKey] = dig
	}
	return r, nil
}

// Lookup returns the reviewed manifest, operation spec, and manifest digest.
func (r *Registry) Lookup(toolKey, opKind string) (Manifest, OperationSpec, [32]byte, error) {
	if r == nil {
		return Manifest{}, OperationSpec{}, [32]byte{}, ErrUnknownTool
	}
	m, ok := r.manifests[toolKey]
	if !ok {
		return Manifest{}, OperationSpec{}, [32]byte{}, fmt.Errorf("%w: %q", ErrUnknownTool, toolKey)
	}
	_, ok = m.Operations[opKind]
	if !ok {
		return Manifest{}, OperationSpec{}, [32]byte{}, fmt.Errorf("%w: %s/%s", ErrUnknownOperation, toolKey, opKind)
	}
	m = cloneManifest(m)
	return m, m.Operations[opKind], r.digests[toolKey], nil
}

// BuildOperationInput is the caller-supplied input to build a canonical
// operation. Notice it deliberately has NO Category or ManifestDigest field:
// those always come from the reviewed manifest (TD-M2-04, T-22).
type BuildOperationInput struct {
	AssessmentID string
	ToolKey      string
	Kind         string
	Target       string
	Port         uint16
	Params       map[string]string
	Destinations []string
	Limits       operation.Limits
}

// BuildOperation constructs a canonical operation.Operation from the trusted
// manifest entry, refusing unknown tools/operations and undeclared destinations.
func (r *Registry) BuildOperation(in BuildOperationInput) (operation.Operation, error) {
	m, opSpec, dig, err := r.Lookup(in.ToolKey, in.Kind)
	if err != nil {
		return operation.Operation{}, err
	}
	for _, d := range in.Destinations {
		if err := m.CheckDestination(in.Target, d); err != nil {
			return operation.Operation{}, err
		}
	}
	return operation.New(operation.Spec{
		AssessmentID:   in.AssessmentID,
		ToolKey:        m.ToolKey,
		Kind:           opSpec.Kind,
		Category:       opSpec.Category, // Always from trusted manifest (TD-M2-04).
		Target:         in.Target,
		Port:           in.Port,
		Params:         in.Params,
		Destinations:   in.Destinations,
		Limits:         in.Limits,
		ManifestDigest: dig, // Always from trusted manifest (TD-M2-04).
	})
}

func validateParamSpec(p ParameterSpec) error {
	switch p.Type {
	case ParamHost, ParamPort, ParamJobPath:
		return nil
	case ParamEnum:
		if len(p.Enum) == 0 {
			return errors.New("enum requires non-empty allowed values")
		}
		return nil
	case ParamIntRange:
		if p.Min > p.Max {
			return errors.New("int_range min > max")
		}
		return nil
	case ParamPinnedID:
		if len(p.AllowIDs) == 0 {
			return errors.New("pinned_id requires non-empty allow_ids")
		}
		return nil
	default:
		return fmt.Errorf("unknown parameter type %q", p.Type)
	}
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isForbiddenHostHeaderParam(name, flag string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	f := strings.ToLower(strings.TrimSpace(flag))
	return n == "host_header" || n == "host-header" || n == "override_host" || f == "-host" || f == "--host-header"
}

func extractDestinationHost(dest string) string {
	d := strings.TrimSpace(dest)
	if d == "" || strings.ContainsAny(d, " \t\r\n/") {
		return ""
	}
	if strings.HasPrefix(d, "[") {
		if ap, err := netip.ParseAddrPort(d); err == nil {
			return ap.Addr().String()
		}
		return ""
	}
	if idx := strings.LastIndexByte(d, ':'); idx > 0 {
		host := d[:idx]
		port := d[idx+1:]
		if host == "" || port == "" {
			return ""
		}
		return strings.ToLower(host)
	}
	return strings.ToLower(d)
}

func isSafeHostToken(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return !strings.Contains(s, "..")
}

// Ensure slices and time remain cleanly used where needed.
var (
	_ = slices.Contains[[]string, string]
	_ = time.Second
)
