package tools

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

var (
	ErrJSONLLineTooLong    = errors.New("tools: jsonl line exceeds limit")
	ErrJSONLTooManyRecords = errors.New("tools: jsonl record count exceeds limit")
	ErrJSONLTotalTooLarge  = errors.New("tools: jsonl total size exceeds limit")
	ErrJSONLDepthExceeded  = errors.New("tools: jsonl nesting depth exceeds limit")
	ErrJSONLMalformed      = errors.New("tools: malformed jsonl record")
	ErrJSONLDuplicateKey   = errors.New("tools: duplicate json key")
)

// JSONLLimits bounds hostile tool output parsing.
type JSONLLimits struct {
	MaxLineBytes  int
	MaxRecords    int
	MaxTotalBytes int64
	MaxDepth      int
}

// DefaultJSONLLimits returns safe conservative defaults for untrusted tool output.
func DefaultJSONLLimits() JSONLLimits {
	return JSONLLimits{
		MaxLineBytes:  256 << 10, // 256 KiB per line
		MaxRecords:    10_000,
		MaxTotalBytes: 16 << 20, // 16 MiB total
		MaxDepth:      16,
	}
}

// ParseJSONL strictly parses newline-delimited JSON objects from r into T.
// It fails closed on oversized lines, excessive total bytes, excessive record
// count, invalid UTF-8, NUL bytes, deeply nested payloads, duplicate object
// keys, unknown struct fields, non-object values, and trailing tokens.
func ParseJSONL[T any](r io.Reader, limits JSONLLimits) ([]T, error) {
	if limits.MaxLineBytes <= 0 {
		limits.MaxLineBytes = DefaultJSONLLimits().MaxLineBytes
	}
	if limits.MaxRecords <= 0 {
		limits.MaxRecords = DefaultJSONLLimits().MaxRecords
	}
	if limits.MaxTotalBytes <= 0 {
		limits.MaxTotalBytes = DefaultJSONLLimits().MaxTotalBytes
	}
	if limits.MaxDepth <= 0 {
		limits.MaxDepth = DefaultJSONLLimits().MaxDepth
	}

	br := bufio.NewReaderSize(r, min(limits.MaxLineBytes+1, 64<<10))
	var (
		out        []T
		totalBytes int64
		lineNo     int
	)

	for {
		line, err := readBoundedLine(br, limits.MaxLineBytes)
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) == 0 {
				break
			}
			if !errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("line %d: %w", lineNo+1, err)
			}
		}
		lineNo++
		totalBytes += int64(len(line))
		if totalBytes > limits.MaxTotalBytes {
			return nil, fmt.Errorf("line %d: %w", lineNo, ErrJSONLTotalTooLarge)
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}
		if len(out) >= limits.MaxRecords {
			return nil, fmt.Errorf("line %d: %w", lineNo, ErrJSONLTooManyRecords)
		}
		if bytes.IndexByte(trimmed, 0) >= 0 || !utf8.Valid(trimmed) {
			return nil, fmt.Errorf("line %d: %w: invalid utf-8 or NUL byte", lineNo, ErrJSONLMalformed)
		}
		if trimmed[0] != '{' {
			return nil, fmt.Errorf("line %d: %w: expected JSON object", lineNo, ErrJSONLMalformed)
		}
		if verr := validateJSONStructure(trimmed, limits.MaxDepth); verr != nil {
			return nil, fmt.Errorf("line %d: %w", lineNo, verr)
		}

		var item T
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if derr := dec.Decode(&item); derr != nil {
			return nil, fmt.Errorf("line %d: %w: %v", lineNo, ErrJSONLMalformed, derr)
		}
		// Reject trailing tokens on the same line (e.g. `{}{}`).
		if extraErr := dec.Decode(&struct{}{}); !errors.Is(extraErr, io.EOF) {
			return nil, fmt.Errorf("line %d: %w: trailing data after JSON object", lineNo, ErrJSONLMalformed)
		}
		out = append(out, item)

		if errors.Is(err, io.EOF) {
			break
		}
	}
	return out, nil
}

func readBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return nil, ErrJSONLLineTooLong
		}
		buf = append(buf, frag...)
		if err == nil {
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, err
	}
}

// validateJSONStructure checks nesting depth and rejects duplicate object keys
// before decoding into a typed struct.
func validateJSONStructure(raw []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return checkJSONValue(dec, 0, maxDepth)
}

func checkJSONValue(dec *json.Decoder, depth, maxDepth int) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrJSONLMalformed, err)
	}
	return checkJSONToken(dec, tok, depth, maxDepth)
}

func checkJSONToken(dec *json.Decoder, tok json.Token, depth, maxDepth int) error {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth+1 > maxDepth {
		return ErrJSONLDepthExceeded
	}
	switch delim {
	case '{':
		seen := map[string]struct{}{}
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("%w: %v", ErrJSONLMalformed, err)
			}
			key, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("%w: non-string object key", ErrJSONLMalformed)
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("%w: %q", ErrJSONLDuplicateKey, key)
			}
			seen[key] = struct{}{}
			if err := checkJSONValue(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return ErrJSONLMalformed
		}
		return nil
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return ErrJSONLMalformed
		}
		return nil
	default:
		return ErrJSONLMalformed
	}
}
