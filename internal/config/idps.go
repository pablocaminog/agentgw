package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Workload maps one externally signed principal to a gateway service identity.
// Neither groups nor permissions are copied from the workload assertion.
type Workload struct {
	ClientID        string   `yaml:"client_id" json:"client_id"`
	ExternalSubject string   `yaml:"external_subject" json:"external_subject"`
	Subject         string   `yaml:"subject" json:"subject"`
	Groups          []string `yaml:"groups,omitempty" json:"groups,omitempty"`
	Scopes          []string `yaml:"scopes" json:"scopes"`
}

// IdentityProviders also normalizes programmatic configurations passed directly
// to auth.New. Legacy auth.oidc retains unqualified subjects.
func (c AuthConfig) IdentityProviders() ([]OIDC, error) {
	list := slices.Clone(c.IDPs)
	legacy := c.OIDC.Issuer != "" || c.OIDC.ClientID != "" || c.OIDC.JWKSURL != "" || c.OIDC.Preset != "" || len(c.OIDC.Workloads) > 0
	if legacy {
		if len(list) > 0 {
			return nil, errors.New("choose auth.oidc or auth.idps, not both")
		}
		list = []OIDC{c.OIDC}
	}
	names, issuers, clients := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, client := range c.Clients {
		clients[client.ID] = true
	}
	for i := range list {
		p := &list[i]
		switch p.Preset {
		case "google_workspace":
			if p.Issuer == "" {
				p.Issuer = "https://accounts.google.com"
			}
		case "okta", "":
		default:
			return nil, errors.New("invalid IdP preset")
		}
		if p.Name == "" {
			p.Name = p.Preset
			if p.Name == "" {
				p.Name = p.Issuer
			}
		}
		if names[p.Name] || issuers[p.Issuer] || p.Name == "" {
			return nil, errors.New("each IdP requires a unique name and issuer")
		}
		names[p.Name] = true
		issuers[p.Issuer] = true
		if !validURL(p.Issuer) || p.Audience == "" && p.ClientID == "" || p.JWKSURL != "" && !validURL(p.JWKSURL) || p.RedirectURL != "" && !validURL(p.RedirectURL) {
			return nil, fmt.Errorf("IdP %q requires a valid issuer, audience and endpoint URLs", p.Name)
		}
		if !legacy && (!secureEndpoint(p.Issuer) || p.JWKSURL != "" && !secureEndpoint(p.JWKSURL) || p.RedirectURL != "" && !secureEndpoint(p.RedirectURL)) {
			return nil, errors.New("IdP endpoints require HTTPS or loopback")
		}
		if p.GroupsClaim == "" {
			p.GroupsClaim = "groups"
		}
		if p.EmailClaim == "" {
			p.EmailClaim = "email"
		}
		if p.HostedDomain != "" && strings.ContainsAny(p.HostedDomain, "@/ \t\n") {
			return nil, errors.New("invalid IdP hosted_domain")
		}
		for _, w := range p.Workloads {
			if clients[w.ClientID] || w.ClientID == "" || w.ExternalSubject == "" || w.Subject == "" || len(w.Scopes) == 0 {
				return nil, errors.New("workloads require a distinct client_id, external_subject, subject and scopes")
			}
			clients[w.ClientID] = true
			for _, scope := range w.Scopes {
				if scope != "ai" && scope != "mcp" {
					return nil, errors.New("workload scopes must be ai or mcp")
				}
			}
		}
	}
	return list, nil
}
