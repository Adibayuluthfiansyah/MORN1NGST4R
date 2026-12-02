package egressproxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/egressclient"
)

const (
	defaultMaxHeaderBytes = 16 * 1024
	defaultMaxHeaderLines = 100
)

var (
	errHeaderTooLarge = errors.New("request header exceeds bound")
	errBadRequest     = errors.New("malformed http request")
	errHostOverride   = errors.New("host header overrides request target")
	errSmuggling      = errors.New("conflicting framing headers")
)

type rawRequestHead struct {
	Method        string
	Target        string
	Proto         string
	Headers       http.Header
	HostValues    []string
	ContentLength int64
	HasTE         bool
	HasCL         bool
}

// readRawRequestHead parses the HTTP/1.1 request line and every raw header
// line BEFORE net/http can discard or overwrite the Host header (closing
// egress-spike E6 gap).
func readRawRequestHead(br *bufio.Reader, maxBytes, maxLines int) (rawRequestHead, error) {
	if maxBytes <= 0 {
		maxBytes = defaultMaxHeaderBytes
	}
	if maxLines <= 0 {
		maxLines = defaultMaxHeaderLines
	}

	var out rawRequestHead
	out.Headers = make(http.Header)
	total := 0

	reqLine, err := readBoundedLine(br, maxBytes-total)
	if err != nil {
		return out, err
	}
	total += len(reqLine) + 2

	parts := strings.Split(reqLine, " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return out, fmt.Errorf("%w: invalid request line", errBadRequest)
	}
	if parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0" {
		return out, fmt.Errorf("%w: unsupported protocol %q", errBadRequest, parts[2])
	}
	out.Method = parts[0]
	out.Target = parts[1]
	out.Proto = parts[2]

	lines := 0
	for {
		line, err := readBoundedLine(br, maxBytes-total)
		if err != nil {
			return out, err
		}
		total += len(line) + 2
		if line == "" {
			break
		}
		lines++
		if lines > maxLines {
			return out, errHeaderTooLarge
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return out, fmt.Errorf("%w: malformed header line", errBadRequest)
		}
		name := line[:colon]
		if strings.ContainsAny(name, " \t") {
			return out, fmt.Errorf("%w: whitespace in header name", errBadRequest)
		}
		val := strings.TrimSpace(line[colon+1:])
		lower := strings.ToLower(name)
		switch lower {
		case "host":
			out.HostValues = append(out.HostValues, val)
		case "transfer-encoding":
			out.HasTE = true
		case "content-length":
			if out.HasCL {
				return out, fmt.Errorf("%w: duplicate Content-Length", errSmuggling)
			}
			cl, err := strconv.ParseInt(val, 10, 64)
			if err != nil || cl < 0 {
				return out, fmt.Errorf("%w: invalid Content-Length", errBadRequest)
			}
			out.HasCL = true
			out.ContentLength = cl
		}
		out.Headers.Add(name, val)
	}

	if out.HasTE && out.HasCL {
		return out, fmt.Errorf("%w: Transfer-Encoding with Content-Length", errSmuggling)
	}
	if len(out.HostValues) > 1 {
		return out, fmt.Errorf("%w: duplicate Host header", errHostOverride)
	}

	return out, nil
}

func readBoundedLine(br *bufio.Reader, remaining int) (string, error) {
	if remaining <= 0 {
		return "", errHeaderTooLarge
	}
	var line []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) == 0 {
				return "", io.EOF
			}
			return "", fmt.Errorf("%w: %v", errBadRequest, err)
		}
		if b == '\n' {
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			return string(line), nil
		}
		line = append(line, b)
		if len(line) > remaining {
			return "", errHeaderTooLarge
		}
	}
}

// validateHostMatch verifies that any supplied Host header matches the
// canonical target host and port.
func validateHostMatch(targetHost string, targetPort uint16, defaultPort uint16, hostValues []string) error {
	if len(hostValues) == 0 {
		return nil
	}
	if len(hostValues) > 1 {
		return fmt.Errorf("%w: multiple Host headers", errHostOverride)
	}
	hdrHost, hdrPort, _, _, err := egressclient.ParseAuthority(hostValues[0], defaultPort)
	if err != nil {
		return fmt.Errorf("%w: invalid Host header: %v", errHostOverride, err)
	}
	if hdrHost != targetHost || hdrPort != targetPort {
		return fmt.Errorf("%w: target=%s:%d host_header=%s:%d", errHostOverride, targetHost, targetPort, hdrHost, hdrPort)
	}
	return nil
}
