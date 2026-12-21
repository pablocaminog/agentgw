package auth

import (
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/pablocaminog/agentgw/internal/config"
)

func prefix(value string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(value); err == nil {
		return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
	}
	return netip.ParsePrefix(value)
}

func (s *Service) trustedIP(ip netip.Addr) bool {
	for _, p := range s.trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Service) clientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, _ := netip.ParseAddr(host)
	ip = ip.Unmap()
	if !s.trustedIP(ip) {
		return ip
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		values = r.Header.Values("X-Real-IP")
		if len(values) > 1 {
			return netip.Addr{}
		}
	}
	// Strip trusted hops from the right. A client can supply arbitrary entries
	// before the first untrusted address, not after it.
	for i := len(values) - 1; i >= 0; i-- {
		hops := strings.Split(values[i], ",")
		for j := len(hops) - 1; j >= 0 && s.trustedIP(ip); j-- {
			ip, err = netip.ParseAddr(strings.TrimSpace(hops[j]))
			if err != nil {
				return netip.Addr{}
			}
			ip = ip.Unmap()
		}
	}
	return ip
}

func certificateMatches(cert *x509.Certificate, match string) bool {
	if match == "" {
		return false
	}
	if match == cert.Subject.CommonName || slices.Contains(cert.DNSNames, match) || slices.Contains(cert.EmailAddresses, match) {
		return true
	}
	for _, uri := range cert.URIs {
		if match == uri.String() {
			return true
		}
	}
	for _, ip := range cert.IPAddresses {
		if match == ip.String() {
			return true
		}
	}
	fingerprint := sha256.Sum256(cert.Raw)
	return strings.EqualFold(strings.ReplaceAll(strings.TrimPrefix(match, "sha256:"), ":", ""), hex.EncodeToString(fingerprint[:]))
}

func bound(b config.Binding, method string) VerifiedIdentity {
	return VerifiedIdentity{Subject: b.Subject, Groups: b.Groups, Scopes: b.Scopes, AuthMethod: method}
}

var errUnauthorized = errors.New("invalid credentials")

func (s *Service) credential(r *http.Request, ip netip.Addr) (VerifiedIdentity, error) {
	ctx := r.Context()
	// cf-aig deliberately takes precedence: other headers may contain an
	// upstream API key on a provider passthrough route, never a fallback.
	if v := r.Header.Values("Cf-Aig-Authorization"); len(v) > 0 {
		return s.bearer(r, v, ip)
	}
	for _, prefix := range []string{"X-Service-Client-", "CF-Access-Client-"} {
		ids, secrets := r.Header.Values(prefix+"Id"), r.Header.Values(prefix+"Secret")
		if len(ids)+len(secrets) == 0 {
			continue
		}
		if len(ids) != 1 || len(secrets) != 1 || ids[0] == "" || secrets[0] == "" {
			return VerifiedIdentity{}, errUnauthorized
		}
		return s.tokenIdentity(ctx, secrets[0], ids[0], ip)
	}
	if v := r.Header.Values("Authorization"); len(v) > 0 {
		return s.bearer(r, v, ip)
	}
	if v := r.Header.Values("Cf-Access-Jwt-Assertion"); len(v) > 0 {
		if len(v) != 1 {
			return VerifiedIdentity{}, errUnauthorized
		}
		return s.jwtIdentity(ctx, v[0])
	}
	for _, name := range []string{"X-Api-Key", "X-Goog-Api-Key"} {
		if v := r.Header.Values(name); len(v) > 0 {
			if len(v) != 1 {
				return VerifiedIdentity{}, errUnauthorized
			}
			return s.tokenIdentity(ctx, v[0], "", ip)
		}
	}
	if s.cfg.AllowQueryKey {
		if v := r.URL.Query()["key"]; len(v) > 0 {
			if len(v) != 1 {
				return VerifiedIdentity{}, errUnauthorized
			}
			return s.tokenIdentity(ctx, v[0], "", ip)
		}
	}
	if len(s.cfg.MTLS) > 0 && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		for _, b := range s.cfg.MTLS {
			if certificateMatches(r.TLS.VerifiedChains[0][0], b.Match) {
				return bound(b, "mtls"), nil
			}
		}
		return VerifiedIdentity{}, errUnauthorized
	}
	for i, p := range s.networks {
		if p.Contains(ip) {
			return bound(s.cfg.IPKeys[i], "ip_key"), nil
		}
	}
	return VerifiedIdentity{}, errUnauthorized
}

func (s *Service) bearer(r *http.Request, values []string, ip netip.Addr) (VerifiedIdentity, error) {
	parts := strings.Fields(values[0])
	if len(values) != 1 || len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return VerifiedIdentity{}, errUnauthorized
	}
	token := parts[1]
	ctx := r.Context()
	if strings.HasPrefix(token, "at_") {
		return s.accessIdentity(ctx, token)
	}
	if strings.Count(token, ".") == 2 && len(s.idps) > 0 {
		return s.jwtIdentity(ctx, token)
	}
	return s.tokenIdentity(ctx, token, "", ip)
}

func (s *Service) Middleware(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := s.clientIP(r)
		id, err := s.credential(r, ip)
		if err == nil && id.Subject != "" {
			if report, ok := r.Context().Value(observerKey{}).(func(string, string)); ok {
				report(id.Subject, id.AuthMethod)
			}
		}
		switch {
		case errors.Is(err, errForbidden):
			http.Error(w, "forbidden", http.StatusForbidden)
		case err != nil && !errors.Is(err, errUnauthorized) && !errors.Is(err, sql.ErrNoRows):
			http.Error(w, "authentication unavailable", http.StatusServiceUnavailable)
		case err != nil || id.Subject == "":
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, s.origin))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case !slices.Contains(id.Scopes, scope) && !(scope == "config:read" && slices.Contains(id.Scopes, "admin")):
			http.Error(w, "insufficient scope", http.StatusForbidden)
		default:
			if ip.IsValid() {
				id.ClientIP = ip.String()
			}
			next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
		}
	})
}
