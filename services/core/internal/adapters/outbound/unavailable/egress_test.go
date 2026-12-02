package unavailable_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/unavailable"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

func TestUnavailableLabAuthorizerFailsClosed(t *testing.T) {
	var auth outbound.LabAuthorizer = unavailable.LabAuthorizer{}
	grant, ok, err := auth.AuthorizeInitialTarget(context.Background(), outbound.LabCheckRequest{
		ProgramID:     "prog-1",
		AssessmentID:  "assess-1",
		CanonicalHost: "127.0.0.1",
		Addr:          netip.MustParseAddr("127.0.0.1"),
		Port:          8080,
		WasLiteralIP:  true,
	})
	if ok {
		t.Fatalf("AuthorizeInitialTarget ok = true, want false")
	}
	if grant.ID != "" || grant.PermittedRange.IsValid() || len(grant.AllowedPorts) != 0 {
		t.Fatalf("AuthorizeInitialTarget grant = %+v, want zero value", grant)
	}
	if !errors.Is(err, outbound.ErrLabAuthorityUnavailable) {
		t.Fatalf("AuthorizeInitialTarget err = %v, want %v", err, outbound.ErrLabAuthorityUnavailable)
	}
}
