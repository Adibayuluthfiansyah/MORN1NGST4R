package assessment

import (
	"errors"
	"testing"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

func TestAddressReadinessRefusesUnverifiedRanges(t *testing.T) {
	s := &Service{}
	for _, target := range []string{"192.0.2.0/24", "2001:db8::/32"} {
		if addrs, _, err := s.resolveTargetAddrs(t.Context(), target); !errors.Is(err, outbound.ErrAddressPolicyRequired) {
			t.Errorf("range readiness accepted %q as %v: %v", target, addrs, err)
		}
	}
}
