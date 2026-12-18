package upstreamauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

func TestAWS(t *testing.T) {
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", t.TempDir()+"/credentials")
	t.Setenv("AWS_CONFIG_FILE", t.TempDir()+"/config")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_DEFAULT_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "false")
	t.Setenv("AWS_ACCESS_KEY_ID", "example-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "example-secret")
	t.Setenv("AWS_SESSION_TOKEN", "example-session")
	const endpoint = "https://bedrock-runtime.us-west-2.amazonaws.com/openai/v1/chat/completions"
	p := config.Provider{Preset: "bedrock", Region: "us-west-2", Auth: config.ProviderAuth{Mode: "aws_sigv4"}}
	t.Run("default chain signs final payload and headers", func(t *testing.T) {
		a, err := newAWS(p)
		if err != nil {
			t.Fatal(err)
		}
		body := []byte(`{"model":"example"}`)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Extra", "final")
		if err := a.apply(r, body, ""); err != nil {
			t.Fatal(err)
		}
		stamp := r.Header.Get("X-Amz-Date")
		if _, err := time.Parse("20060102T150405Z", stamp); err != nil {
			t.Fatal(err)
		}
		hash := fmt.Sprintf("%x", sha256.Sum256(body))
		if r.Header.Get("X-Amz-Content-Sha256") != hash || r.Header.Get("X-Amz-Security-Token") != "example-session" {
			t.Fatal("missing payload digest or session token")
		}
		// Independently verify the wire signature, including the service scope,
		// translated bytes and any extra headers already on the request.
		const signed = "content-length;content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token;x-extra"
		canonical := fmt.Sprintf("POST\n/openai/v1/chat/completions\n\ncontent-length:%d\ncontent-type:application/json\nhost:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\nx-amz-security-token:example-session\nx-extra:final\n\n%s\n%s", len(body), r.Host, hash, stamp, signed, hash)
		scope := stamp[:8] + "/us-west-2/bedrock/aws4_request"
		toSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%x", stamp, scope, sha256.Sum256([]byte(canonical)))
		key := []byte("AWS4example-secret")
		for _, step := range []string{stamp[:8], "us-west-2", "bedrock", "aws4_request", toSign} {
			mac := hmac.New(sha256.New, key)
			mac.Write([]byte(step))
			key = mac.Sum(nil)
		}
		want := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=example-key/%s, SignedHeaders=%s, Signature=%x", scope, signed, key)
		if r.Header.Get("Authorization") != want {
			t.Fatal("invalid Bedrock SigV4 signature")
		}
	})

	p.Auth.RoleARN = "arn:aws:iam::123456789012:role/example"
	for _, mode := range []string{"aws_sigv4", "oidc_exchange"} {
		t.Run(mode+" STS", func(t *testing.T) {
			p := p
			p.Auth.Mode = mode
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				action := r.PostFormValue("Action")
				subject := r.PostFormValue("WebIdentityToken")
				if r.PostFormValue("RoleArn") != p.Auth.RoleARN || r.PostFormValue("RoleSessionName") == "" {
					t.Error("STS role or session missing")
				}
				if mode == "aws_sigv4" {
					if action != "AssumeRole" || !strings.Contains(r.Header.Get("Authorization"), "Credential=example-key/") {
						t.Error("role assumption did not use default credentials")
					}
				} else if action != "AssumeRoleWithWebIdentity" || subject == "" || r.Header.Get("Authorization") != "" {
					t.Error("expected unsigned web identity exchange")
				}
				n := calls.Add(1)
				ttl := time.Hour
				if n == 1 && mode == "oidc_exchange" {
					ttl = 30 * time.Second
				}
				w.Header().Set("Content-Type", "text/xml")
				fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>temp-%[2]s-%[3]d</AccessKeyId><SecretAccessKey>temp-secret</SecretAccessKey><SessionToken>session-%[3]d</SessionToken><Expiration>%[4]s</Expiration></Credentials></%[1]sResult></%[1]sResponse>`, action, subject, n, time.Now().Add(ttl).UTC().Format(time.RFC3339))
			}))
			defer s.Close()
			t.Setenv("AWS_ENDPOINT_URL_STS", s.URL)
			a, err := newAWS(p)
			if err != nil {
				t.Fatal(err)
			}
			sign := func(subject string, generation int) {
				t.Helper()
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
				if err := a.apply(r, nil, subject); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(r.Header.Get("Authorization"), fmt.Sprintf("Credential=temp-%s-%d/", subject, generation)) || r.Header.Get("X-Amz-Security-Token") != fmt.Sprintf("session-%d", generation) {
					t.Fatal("wrong STS credentials used for Bedrock")
				}
			}
			if mode == "aws_sigv4" {
				sign("", 1)
				sign("", 1)
			} else {
				sign("worker-one", 1)
				sign("worker-one", 2) // Refresh before expiry.
				sign("worker-two", 3)
				sign("worker-one", 2) // Never share a role session across assertions.
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
				if a.apply(r, nil, "") == nil || r.Header.Get("Authorization") != "" {
					t.Fatal("missing workload token fell back to ambient credentials")
				}
			}
		})
	}
}
