package tools

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

var (
	ErrOptionInjection   = errors.New("tools: option injection rejected")
	ErrInvalidParameter  = errors.New("tools: invalid parameter value")
	ErrPathEscape        = errors.New("tools: path escapes job directory")
	ErrHostOverrideParam = errors.New("tools: Host header override is forbidden")
	ErrSecretLeaked      = errors.New("tools: secret material rejected in unsafe channel")
)

// Invocation holds the validated, shell-free execution specification ready for
// sandbox launch, along with redacted argv for logs/audit/evidence and an
// explicit cleanup callback for any protected secret file (S1.4, D-43, D-52).
type Invocation struct {
	BinaryPath   string
	Argv         []string
	RedactedArgv []string
	Env          []string
	SecretFile   string // Empty when no secrets were delivered; excluded from evidence.
	Cleanup      func() error
}

// InvocationInput supplies runtime parameters, job scratch directory, optional
// platform-controlled proxy endpoint, and optional secret payload.
type InvocationInput struct {
	ToolKey       string
	Kind          string
	JobDir        string
	Params        map[string]string
	PlatformProxy string // Set ONLY by platform (never inherited from host env).
	SecretPayload []byte // Delivered ONLY via protected_file when verified (D-52).
}

// PrepareInvocation validates all parameters against the reviewed manifest,
// enforces option-injection guards, constructs an allow-listed environment,
// writes any required secret to an owner-only 0600 file inside JobDir, and
// returns both execution Argv and RedactedArgv.
func (r *Registry) PrepareInvocation(in InvocationInput) (Invocation, error) {
	m, opSpec, _, err := r.Lookup(in.ToolKey, in.Kind)
	if err != nil {
		return Invocation{}, err
	}
	if !filepath.IsAbs(in.JobDir) || strings.Contains(in.JobDir, "\x00") {
		return Invocation{}, fmt.Errorf("%w: job_dir must be an absolute path", ErrInvalidParameter)
	}
	cleanJobDir := filepath.Clean(in.JobDir)

	// Reject any unknown parameter key (closed schema, S1.4 rule 1).
	for k := range in.Params {
		if _, ok := opSpec.Parameters[k]; !ok {
			return Invocation{}, fmt.Errorf("%w: undeclared parameter %q", ErrInvalidParameter, k)
		}
	}

	// Deterministic parameter ordering so argv is reproducible and auditable.
	keys := make([]string, 0, len(opSpec.Parameters))
	for k := range opSpec.Parameters {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	argv := make([]string, 0, 1+len(opSpec.FixedFlags)+len(keys)*2+2)
	argv = append(argv, m.BinaryPath)
	argv = append(argv, opSpec.FixedFlags...)

	var positionals []string
	for _, k := range keys {
		spec := opSpec.Parameters[k]
		val, present := in.Params[k]
		if !present || val == "" {
			if spec.Required {
				return Invocation{}, fmt.Errorf("%w: missing required parameter %q", ErrInvalidParameter, k)
			}
			continue
		}
		validated, err := ValidateParamValue(spec, val, cleanJobDir)
		if err != nil {
			return Invocation{}, fmt.Errorf("param %q: %w", k, err)
		}
		if spec.Flag != "" {
			argv = append(argv, spec.Flag, validated)
		} else {
			positionals = append(positionals, validated)
		}
	}

	// Secret delivery (S1.4 rule 3, D-52): never in argv, env, or stdin.
	var secretFile string
	cleanup := func() error { return nil }
	if opSpec.NeedsSecrets || len(in.SecretPayload) > 0 {
		if !opSpec.NeedsSecrets {
			return Invocation{}, fmt.Errorf("%w: operation %s/%s does not declare secret use", ErrSecretDeliveryBlocked, m.ToolKey, opSpec.Kind)
		}
		if m.SecretDelivery != SecretDeliveryProtectedFile || !m.SandboxSecretDeliveryVerified {
			return Invocation{}, ErrSecretDeliveryBlocked
		}
		if len(in.SecretPayload) == 0 {
			return Invocation{}, fmt.Errorf("%w: secret payload required", ErrInvalidParameter)
		}
		sf, err := writeProtectedSecretFile(cleanJobDir, in.SecretPayload)
		if err != nil {
			return Invocation{}, err
		}
		secretFile = sf
		cleanup = func() error {
			// Overwrite with zeros before unlinking on memory-backed job scratch dir.
			if fi, serr := os.Stat(secretFile); serr == nil && fi.Size() > 0 {
				_ = os.WriteFile(secretFile, make([]byte, fi.Size()), 0o600)
			}
			err := os.Remove(secretFile)
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		argv = append(argv, m.SecretFlag, secretFile)
	}

	if len(positionals) > 0 {
		if m.SupportsDoubleDash {
			argv = append(argv, "--")
		}
		argv = append(argv, positionals...)
	}

	env, err := BuildSafeEnv(cleanJobDir, in.PlatformProxy)
	if err != nil {
		_ = cleanup()
		return Invocation{}, err
	}

	redacted := RedactArgs(argv, secretFile, in.SecretPayload)
	return Invocation{
		BinaryPath:   m.BinaryPath,
		Argv:         argv,
		RedactedArgv: redacted,
		Env:          env,
		SecretFile:   secretFile,
		Cleanup:      cleanup,
	}, nil
}

// ValidateParamValue enforces S1.4 rules 1 & 2 (typed schema + option-injection guards).
func ValidateParamValue(spec ParameterSpec, raw string, jobDir string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty value", ErrInvalidParameter)
	}
	// Option-injection & control-character guards on EVERY value slot (S1.4 rule 2).
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("%w: CR/LF/NUL forbidden", ErrOptionInjection)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%w: control character forbidden", ErrOptionInjection)
		}
	}
	if strings.HasPrefix(raw, "-") {
		return "", fmt.Errorf("%w: leading '-' forbidden", ErrOptionInjection)
	}
	if strings.HasPrefix(raw, "@") {
		return "", fmt.Errorf("%w: '@file' form forbidden", ErrOptionInjection)
	}
	if strings.HasPrefix(strings.ToLower(raw), "file:") {
		return "", fmt.Errorf("%w: 'file:' form forbidden", ErrOptionInjection)
	}
	if looksLikeHostHeaderOverride(raw) {
		return "", ErrHostOverrideParam
	}

	switch spec.Type {
	case ParamHost:
		if strings.ContainsAny(raw, " \t/:@?#\\") {
			return "", fmt.Errorf("%w: invalid host %q", ErrInvalidParameter, raw)
		}
		if ip, err := netip.ParseAddr(raw); err == nil {
			return ip.Unmap().String(), nil
		}
		if !isSafeHostToken(raw) {
			return "", fmt.Errorf("%w: invalid hostname %q", ErrInvalidParameter, raw)
		}
		return strings.ToLower(raw), nil

	case ParamPort:
		p, err := strconv.Atoi(raw)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("%w: port %q out of 1..65535", ErrInvalidParameter, raw)
		}
		return strconv.Itoa(p), nil

	case ParamEnum:
		if !slices.Contains(spec.Enum, raw) {
			return "", fmt.Errorf("%w: value %q not in enum", ErrInvalidParameter, raw)
		}
		return raw, nil

	case ParamIntRange:
		n, err := strconv.Atoi(raw)
		if err != nil || n < spec.Min || n > spec.Max {
			return "", fmt.Errorf("%w: integer %q outside [%d,%d]", ErrInvalidParameter, raw, spec.Min, spec.Max)
		}
		return strconv.Itoa(n), nil

	case ParamJobPath:
		if filepath.IsAbs(raw) {
			return "", fmt.Errorf("%w: absolute path %q forbidden", ErrPathEscape, raw)
		}
		joined := filepath.Clean(filepath.Join(jobDir, raw))
		rel, err := filepath.Rel(jobDir, joined)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			return "", fmt.Errorf("%w: %q escapes job directory", ErrPathEscape, raw)
		}
		return joined, nil

	case ParamPinnedID:
		if !slices.Contains(spec.AllowIDs, raw) {
			return "", fmt.Errorf("%w: identifier %q not in pinned allow-list", ErrInvalidParameter, raw)
		}
		return raw, nil

	default:
		return "", fmt.Errorf("%w: unknown parameter type %q", ErrInvalidParameter, spec.Type)
	}
}

// BuildSafeEnv constructs a minimal allow-listed environment pointing HOME and
// XDG_* into jobDir, stripping all inherited variables (including proxy vars),
// and setting proxy variables ONLY when explicitly supplied by the platform (S1.4 rules 2 & 5).
func BuildSafeEnv(jobDir string, platformProxy string) ([]string, error) {
	if !filepath.IsAbs(jobDir) || strings.ContainsAny(jobDir, "\r\n\x00") {
		return nil, fmt.Errorf("%w: invalid jobDir", ErrInvalidParameter)
	}
	clean := filepath.Clean(jobDir)
	env := []string{
		"HOME=" + clean,
		"XDG_CONFIG_HOME=" + filepath.Join(clean, ".config"),
		"XDG_CACHE_HOME=" + filepath.Join(clean, ".cache"),
		"XDG_DATA_HOME=" + filepath.Join(clean, ".local", "share"),
		"TMPDIR=" + clean,
		"LC_ALL=C",
	}
	if strings.TrimSpace(platformProxy) != "" {
		if strings.ContainsAny(platformProxy, "\r\n\x00 ") {
			return nil, fmt.Errorf("%w: invalid platform proxy value", ErrInvalidParameter)
		}
		env = append(env,
			"HTTP_PROXY="+platformProxy,
			"HTTPS_PROXY="+platformProxy,
			"ALL_PROXY="+platformProxy,
			"NO_PROXY=",
		)
	}
	return env, nil
}

// RedactArgs returns a copy of argv safe for logging, audit, and evidence (S1.4 rule 6).
func RedactArgs(argv []string, secretFile string, secretPayload []byte) []string {
	out := make([]string, len(argv))
	secretStr := string(secretPayload)
	for i, a := range argv {
		v := a
		if secretFile != "" && v == secretFile {
			v = "[REDACTED_SECRET_FILE]"
		}
		if secretStr != "" && strings.Contains(v, secretStr) {
			v = strings.ReplaceAll(v, secretStr, "[REDACTED]")
		}
		out[i] = v
	}
	return out
}

// ScanForSecrets checks argv, env, and arbitrary output/log/evidence buffers
// for raw secret leakage (G-redact, S1.4 rule 3).
func ScanForSecrets(secrets []string, surfaces ...[]string) error {
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		for _, surf := range surfaces {
			for _, item := range surf {
				if strings.Contains(item, sec) {
					return ErrSecretLeaked
				}
			}
		}
	}
	return nil
}

func looksLikeHostHeaderOverride(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	return strings.HasPrefix(low, "host:") || strings.HasPrefix(low, "host ")
}

func writeProtectedSecretFile(jobDir string, payload []byte) (string, error) {
	f, err := os.CreateTemp(jobDir, ".secret-*")
	if err != nil {
		return "", fmt.Errorf("create protected secret file: %w", err)
	}
	path := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("chmod protected secret file: %w", err)
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("write protected secret file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("close protected secret file: %w", err)
	}
	return path, nil
}
