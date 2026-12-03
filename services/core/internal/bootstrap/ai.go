package bootstrap

import (
	aiadapter "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/ai"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/adapters/outbound/persistence"
	appai "github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/application/ai"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/infrastructure/ids"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/inbound"
	"github.com/Adibayuluthfiansyah/MORN1NGST4R/services/core/internal/ports/outbound"
)

func aiProviders(policy outbound.AddressPolicy, verify aiadapter.ForwardingCheck) map[string]outbound.AIProvider {
	return map[string]outbound.AIProvider{
		"loopback": aiadapter.NewLoopback(verify), "openai_compatible": aiadapter.NewOpenAICompatible(policy),
	}
}

// NewAIExecutor composes AI inference for an already authorized, claimed AI job.
// It receives the worker-role DB and has no tool or authorization mutation ports.
func NewAIExecutor(db *persistence.DB, sink outbound.AuditSink, credentials outbound.CredentialStore, policy outbound.AddressPolicy, verify aiadapter.ForwardingCheck) *appai.Service {
	return appai.New(appai.Deps{
		Store: db.AI(sink), Audit: sink, Credentials: credentials, Providers: aiProviders(policy, verify), NewID: ids.New,
	})
}

// NewAIAdministration composes the provider configuration use case over the API role.
func NewAIAdministration(db *persistence.DB, sink outbound.AuditSink, credentials outbound.CredentialStore, policy outbound.AddressPolicy, verify aiadapter.ForwardingCheck, reauth inbound.Reauth) *appai.Service {
	return appai.New(appai.Deps{
		Admin: db.AI(sink), Tx: db.Transactor(), Audit: sink, Reauth: reauth, Credentials: credentials,
		Providers: aiProviders(policy, verify), NewID: ids.New,
	})
}
