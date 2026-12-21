package config

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Snapshot projects a loaded configuration for read-only inspection. Only add
// explicitly public fields here: a Config may already contain resolved secrets.
func Snapshot(c Config) map[string]any {
	s, d, t := c.Server, c.DLP, c.Telemetry
	origin := snapshotOrigin(s.Origin)
	payload := cmp.Or(t.PayloadStorage, "none")
	return view{
		"version": c.Version,
		"server": view{
			"listen": label(s.Listen), "admin_listen": label(s.AdminListen), "origin": origin,
			"cert_file_configured": s.CertFile != "", "key_file_configured": s.KeyFile != "",
			"client_ca_configured": s.ClientCA != "", "require_client_cert": s.RequireClientCert,
		},
		"storage": view{
			"path_configured": c.Storage.Path != "", "in_memory": c.Storage.Path == ":memory:",
			"master_key_configured": c.Storage.MasterKey != "", "cache_size": c.Storage.CacheSize,
		},
		"admin_mcp": view{"enabled": c.AdminMCP.Enabled},
		"auth":      authSnapshot(c.Auth, origin),
		"dlp": view{
			"enabled": d.Enabled, "prompt_injection": d.PromptInjection, "action": cmp.Or(d.Action, "block"),
			"webhook_origin": snapshotOrigin(d.Webhook), "patterns_count": len(d.Patterns), "window": cmp.Or(d.Window, 128),
		},
		"telemetry": view{
			"dashboard": t.Dashboard, "config_portal": t.ConfigPortal, "format": label(t.Format),
			"payload_storage": payload, "retention_days": t.RetentionDays,
			"sinks": projectList(t.Sinks, func(s Sink) view {
				batch := cmp.Or(s.BatchSize, 100)
				if s.Type == "http" {
					batch = 1
				}
				return view{
					"type": s.Type, "url_origin": snapshotOrigin(s.URL), "path_configured": s.Path != "",
					"headers_count": len(s.Headers), "payload_storage": cmp.Or(s.PayloadStorage, payload),
					"retries": s.Retries, "flush_interval": cmp.Or(s.FlushInterval, time.Second).String(),
					"max_bytes": cmp.Or(s.MaxBytes, 10<<20), "batch_size": batch,
				}
			}),
		},
		"ai_gateway": aiSnapshot(c.AIGateway),
		"mcp_portal": mcpSnapshot(c.MCPPortal),
	}
}

type view = map[string]any

func snapshotOrigin(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || strings.Contains(u.Host, "%") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// Identifiers can themselves be email addresses or issuer-qualified external
// subjects (base64url(http[s]://...) + ":" + subject). Keep model IDs such
// as edge/@cf/vendor/model intact, but never print embedded contact details.
func label(s string) string {
	if strings.Contains(s, "://") {
		return cmp.Or(snapshotOrigin(s), "[redacted]")
	}
	if strings.HasPrefix(s, "aHR0c") && strings.Contains(s, ":") || strings.ContainsAny(s, "?#\r\n") || strings.HasPrefix(s, "/") {
		return "[redacted]"
	}
	if before, after, found := strings.Cut(s, "@"); found && (!(before == "" || strings.HasSuffix(before, "/")) || !strings.HasPrefix(after, "cf/") || strings.Contains(after, "@")) {
		return "[redacted]"
	}
	return s
}

func labels(in []string) []string { return projectList(in, label) }

func projectList[T, U any](in []T, project func(T) U) []U {
	out := make([]U, len(in))
	for i, item := range in {
		out[i] = project(item)
	}
	return out
}

func projectMap[T, U any](in map[string]T, project func(string, T) U) view {
	out := make(view, len(in))
	// Distinct private keys must not overwrite each other or a public key.
	var private []string
	for key, item := range in {
		if label(key) != key {
			private = append(private, key)
			continue
		}
		out[key] = project(key, item)
	}
	slices.Sort(private)
	for i := 0; len(private) > 0; i++ {
		key := fmt.Sprintf("[redacted %d]", i+1)
		if _, exists := out[key]; !exists {
			out[key] = project(key, in[private[0]])
			private = private[1:]
		}
	}
	return out
}

func authSnapshot(a AuthConfig, origin string) view {
	// IdentityProviders applies the same presets and claim defaults as login.
	providers, _ := a.IdentityProviders()
	idp := func(o OIDC) view {
		redirect := snapshotOrigin(o.RedirectURL)
		if o.RedirectURL == "" && o.ClientID != "" {
			redirect = origin
		}
		return view{
			"name": label(o.Name), "preset": o.Preset, "issuer_origin": snapshotOrigin(o.Issuer),
			"jwks_origin": snapshotOrigin(o.JWKSURL), "redirect_origin": redirect,
			"client_id_configured": o.ClientID != "", "client_secret_configured": o.ClientSecret != "",
			"audience_configured": o.Audience != "" || o.ClientID != "", "hosted_domain_configured": o.HostedDomain != "",
			"groups_claim": label(o.GroupsClaim), "email_claim": label(o.EmailClaim), "scopes": labels(o.Scopes),
			"workloads": projectList(o.Workloads, func(w Workload) view {
				return view{"client_id": label(w.ClientID), "external_subject_configured": w.ExternalSubject != "",
					"subject": label(w.Subject), "groups": labels(w.Groups), "scopes": labels(w.Scopes)}
			}),
		}
	}
	legacy := view{}
	if len(a.IDPs) == 0 && len(providers) > 0 {
		legacy = idp(providers[0])
		providers = nil
	}
	binding := func(b Binding) view {
		return view{"match_configured": b.Match != "", "subject": label(b.Subject), "groups": labels(b.Groups), "scopes": labels(b.Scopes)}
	}
	return view{
		"allow_query_key": a.AllowQueryKey, "trusted_proxies_count": len(a.TrustedProxies),
		"ip_keys": projectList(a.IPKeys, binding), "mtls": projectList(a.MTLS, binding),
		"oidc": legacy, "idps": projectList(providers, idp),
		"tokens": projectList(a.Tokens, func(t Token) view {
			method := "api_key"
			if t.ClientID != "" {
				method = "service_token"
			}
			token := view{
				"id": label(t.ID), "subject": label(t.Subject), "groups": labels(t.Groups), "scopes": labels(t.Scopes),
				"method": cmp.Or(t.Method, method), "client_id": label(t.ClientID), "allowed_cidrs_count": len(t.AllowedCIDRs),
				"secret_configured": t.Secret != "", "email_configured": t.Email != "",
			}
			if !t.ExpiresAt.IsZero() {
				token["expires_at"] = t.ExpiresAt.UTC().Format(time.RFC3339Nano)
			}
			return token
		}),
		"users": projectList(a.Users, func(u User) view {
			return view{"subject": label(u.Subject), "groups": labels(u.Groups), "scopes": labels(u.Scopes),
				"email_configured": u.Email != "", "password_hash_configured": u.PasswordHash != ""}
		}),
		"clients": projectList(a.Clients, func(c Client) view {
			grants := labels(c.GrantTypes)
			if len(grants) == 0 {
				grants = []string{"authorization_code", "refresh_token"}
			}
			return view{"id": label(c.ID), "subject": label(c.Subject), "scopes": labels(c.Scopes), "grant_types": grants,
				"secret_configured": c.Secret != "", "redirect_origins": projectList(c.RedirectURIs, snapshotOrigin)}
		}),
	}
}

func oauthSnapshot(o UpstreamOAuth) view {
	return view{
		"client_id_configured": o.ClientID != "", "client_secret_configured": o.ClientSecret != "",
		"auth_origin": snapshotOrigin(o.AuthURL), "token_origin": snapshotOrigin(o.TokenURL),
		"callback_origin": snapshotOrigin(o.CallbackURL), "scopes": labels(o.Scopes),
	}
}

func providerSnapshot(_ string, p Provider) view {
	a := p.Auth
	return view{
		"preset": p.Preset, "type": p.Type, "region": label(p.Region), "base_origin": snapshotOrigin(p.BaseURL),
		"account_id_configured": p.AccountID != "", "gateway_id_configured": p.GatewayID != "",
		"auth_mode": p.Mode(), "api_key_configured": p.APIKey != "", "extra_headers_count": len(p.ExtraHeaders),
		"auth": view{
			"mode": p.Mode(), "region": label(a.Region), "role_arn_configured": a.RoleARN != "",
			"credentials_file_configured": a.CredentialsFile != "", "audience_configured": a.Audience != "",
			"issuer_origin": snapshotOrigin(a.Issuer), "jwks_origin": snapshotOrigin(a.JWKSURL), "token_origin": snapshotOrigin(a.TokenURL),
			"client_id_configured": a.ClientID != "", "client_secret_configured": a.ClientSecret != "",
			"subject_token_env_configured": a.SubjectTokenEnv != "", "subject_token_file_configured": a.SubjectTokenFile != "",
			"subject_token_header_configured": a.SubjectTokenHeader != "", "cert_file_configured": a.CertFile != "",
			"key_file_configured": a.KeyFile != "", "ca_file_configured": a.CAFile != "", "scopes": labels(a.Scopes),
			"oauth": oauthSnapshot(a.OAuth), "exchange_params_count": len(a.ExchangeParams),
		},
	}
}

func aiSnapshot(a AIGatewayConfig) view {
	return view{
		"providers": projectMap(a.Providers, providerSnapshot),
		"models": projectMap(a.Models, func(_ string, m Model) view {
			return view{"capabilities": labels(m.Capabilities), "context_window": m.ContextWindow, "local": m.Local,
				"quality": projectMap(m.Quality, func(_ string, score float64) float64 { return score })}
		}),
		"pricing": projectMap(a.Pricing, func(_ string, p Price) view { return view{"input": p.Input, "output": p.Output} }),
		"routes": projectMap(a.Routes, func(_ string, r Route) view {
			return view{"gateways": labels(r.Gateways), "cache_ttl": r.CacheTTL.String(), "retries": r.Retries,
				"targets": projectList(r.Targets, func(t Target) view {
					return view{"provider": label(t.Provider), "model": label(t.Model), "priority": t.Priority, "weight": max(1, t.Weight)}
				})}
		}),
		"policies": projectList(a.Policies, func(p AIPolicy) view {
			return view{
				"id": label(p.ID), "subjects": labels(p.Subjects), "groups": labels(p.Groups), "tokens": labels(p.Tokens),
				"providers": labels(p.Providers), "models": labels(p.Models), "rpm": p.RPM, "tpm": p.TPM, "budget_usd": p.BudgetUSD,
				"window": cmp.Or(p.Window, 24*time.Hour).String(), "alerts": append([]float64{}, p.Alerts...), "webhook_origin": snapshotOrigin(p.Webhook),
			}
		}),
		"auto": autoSnapshot(a.Auto),
	}
}

func autoSnapshot(a AutoConfig) view {
	cl, h := a.Classifier, a.Health
	return view{
		"enabled": a.Enabled, "default_profile": cmp.Or(a.DefaultProfile, "balanced"),
		"profiles": projectMap(autoProfiles, func(name string, _ AutoProfile) view {
			p := a.Profile(name)
			return view{"cost": p.Cost, "latency": p.Latency, "quality": p.Quality, "error": p.Error, "local_first": p.LocalFirst}
		}),
		"tiers":               projectMap(a.Tiers, func(_ string, models []string) []string { return labels(models) }),
		"budget_downgrade_at": cmp.Or(a.BudgetDowngradeAt, .8), "retries": a.Retries, "cache_ttl": a.CacheTTL.String(),
		"health": view{"error_threshold": cmp.Or(h.ErrorThreshold, 3), "cooldown": cmp.Or(h.Cooldown, 30*time.Second).String()},
		"classifier": view{"enabled": cl.Enabled, "provider": label(cl.Provider), "model": label(cl.Model),
			"timeout": min(cmp.Or(cl.Timeout, 75*time.Millisecond), 100*time.Millisecond).String()},
	}
}

func identitySnapshot(r IdentityRule) view {
	return view{"subjects": labels(r.Subjects), "groups": labels(r.Groups), "tokens": labels(r.Tokens),
		"issuers": labels(r.Issuers), "auth_methods": labels(r.AuthMethods)}
}

func approvalSnapshot(a Approval) view {
	return view{"mode": cmp.Or(a.Mode, "auto"), "email_configured": a.Email != ""}
}

func mcpServerSnapshot(name string, s MCPServer) view {
	disabled := s.DefaultDisabled == nil || *s.DefaultDisabled
	status := "disabled"
	if !disabled {
		status = "approved"
	}
	return view{
		"transport": s.Transport, "url_origin": snapshotOrigin(s.URL), "proxy_origin": snapshotOrigin(s.Proxy),
		"command_configured": s.Command != "", "args_count": len(s.Args), "env_allowlist_count": len(s.EnvAllowlist),
		"prefix": label(cmp.Or(s.Prefix, name)), "auth_mode": cmp.Or(s.AuthMode, "none"), "credential_configured": s.Credential != "",
		"upstream_identity_configured": s.UpstreamIdentity != "", "default_disabled": disabled, "require_per_user": s.RequirePerUser,
		"oauth": oauthSnapshot(s.OAuth), "identity": identitySnapshot(s.Identity), "approval": approvalSnapshot(s.Approval),
		"tools": projectMap(s.Tools, func(key string, t Tool) view {
			approval := s.Approval
			if !approval.Human() && t.Approval.Mode != "" {
				approval = t.Approval
			}
			return view{"alias": label(cmp.Or(t.Alias, key)), "status": cmp.Or(t.Status, status), "read_only": t.ReadOnly,
				"cache_ttl": t.CacheTTL.String(), "identity": identitySnapshot(t.Identity), "approval": approvalSnapshot(approval)}
		}),
	}
}

func mcpSnapshot(m MCPPortalConfig) view {
	a := m.Approvals
	s := a.SMTP
	return view{
		"sync_interval": m.SyncInterval.String(),
		"approvals": view{
			"ttl": cmp.Or(a.TTL, 10*time.Minute).String(), "contacts_count": len(a.Contacts),
			"smtp": view{"addr_configured": s.Addr != "", "from_configured": s.From != "", "implicit_tls": s.ImplicitTLS,
				"username_configured": s.Username != "", "password_configured": s.Password != ""},
		},
		"servers": projectMap(m.Servers, mcpServerSnapshot),
		"portals": projectMap(m.Portals, func(_ string, p Portal) view {
			return view{"servers": labels(p.Servers), "identity": identitySnapshot(p.Identity), "code_mode": cmp.Or(p.CodeMode, "disabled"),
				"timeout": cmp.Or(p.Timeout, 3*time.Second).String(), "max_calls": cmp.Or(p.MaxCalls, 16)}
		}),
		"policies": projectList(m.Policies, func(p MCPPolicy) view {
			return view{"subjects": labels(p.Subjects), "groups": labels(p.Groups), "tokens": labels(p.Tokens),
				"portals": labels(p.Portals), "servers": labels(p.Servers), "tools": labels(p.Tools), "expression_configured": p.Expression != ""}
		}),
	}
}
