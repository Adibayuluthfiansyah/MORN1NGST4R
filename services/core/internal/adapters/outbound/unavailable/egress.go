package unavailable

import (
	"context"

	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

// LabAuthorizer refuses every lab exemption check until M17 is implemented.
type LabAuthorizer struct{}

func (LabAuthorizer) AuthorizeInitialTarget(context.Context, outbound.LabCheckRequest) (outbound.LabGrant, bool, error) {
	return outbound.LabGrant{}, false, outbound.ErrLabAuthorityUnavailable
}
