// Package storage groups the persistent capabilities of a gateway. Each
// interface lives next to the code that consumes the stored data.
package storage

import (
	"github.com/pablocaminog/agentgw/internal/auth"
	"github.com/pablocaminog/agentgw/internal/cache"
	"github.com/pablocaminog/agentgw/internal/mcpportal"
	"github.com/pablocaminog/agentgw/internal/policy"
	"github.com/pablocaminog/agentgw/internal/telemetry"
)

type Stores struct {
	Tokens  auth.TokenStore
	Vault   auth.VaultStore
	Budgets policy.BudgetStore
	Catalog mcpportal.CatalogStore
	Cache   cache.CacheStore
	Audit   telemetry.AuditStore
}
