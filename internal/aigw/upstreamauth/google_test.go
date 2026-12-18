package upstreamauth

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pablocaminog/agentgw/internal/config"
)

func checkGoogleBearer(t *testing.T, g *googleAuth, assertion, want string) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://example.test/v1beta/models", nil)
	if err := g.apply(r, assertion); err != nil {
		t.Error(err)
	} else if r.Header.Get("Authorization") != "Bearer "+want {
		t.Error("wrong Google bearer credential")
	}
}

func TestGCP(t *testing.T) {
	const audience = "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/oidc"
	const scope = "https://www.googleapis.com/auth/cloud-platform"
	var calls atomic.Int32
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" ||
			r.PostFormValue("subject_token_type") != "urn:ietf:params:oauth:token-type:jwt" ||
			r.PostFormValue("requested_token_type") != "urn:ietf:params:oauth:token-type:access_token" ||
			r.PostFormValue("audience") != audience || r.PostFormValue("scope") != scope {
			t.Error("invalid Google STS exchange parameters")
		}
		subject := r.PostFormValue("subject_token")
		if subject == "rejected-assertion" {
			http.Error(w, subject, http.StatusForbidden)
			return
		}
		n := calls.Add(1)
		expires := 3600
		if n == 1 {
			expires = 30
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token_type":"Bearer","access_token":"access-%s-%d","expires_in":%d}`, subject, n, expires)
	}))
	defer sts.Close()
	g, err := newGoogle(config.Provider{Type: "gemini", Auth: config.ProviderAuth{Mode: "oidc_exchange", TokenURL: sts.URL, Audience: audience}})
	if err != nil {
		t.Fatal(err)
	}
	checkGoogleBearer(t, g, "one", "access-one-1")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { checkGoogleBearer(t, g, "one", "access-one-2") })
	}
	wg.Wait()
	checkGoogleBearer(t, g, "two", "access-two-3")
	checkGoogleBearer(t, g, "one", "access-one-2")
	for _, assertion := range []string{"", "rejected-assertion"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/", nil)
		if err := g.apply(r, assertion); err == nil || strings.Contains(err.Error(), "rejected-assertion") || r.Header.Get("Authorization") != "" {
			t.Fatal("failed exchange exposed or reused credentials")
		}
	}

	// An operator-provided external_account file uses the same Google STS
	// flow, but the SDK reads its subject token from the configured file.
	dir := t.TempDir()
	jwtPath := filepath.Join(dir, "subject.jwt")
	if err := os.WriteFile(jwtPath, []byte("from-file"), 0600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "credentials.json")
	data := fmt.Sprintf(`{"type":"external_account","audience":%q,"subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`, audience, sts.URL, jwtPath)
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(dir, "missing"))
	adc, err := newGoogle(config.Provider{Auth: config.ProviderAuth{Mode: "gcp_adc", CredentialsFile: file}})
	if err != nil {
		t.Fatal(err)
	}
	checkGoogleBearer(t, adc, "", "access-from-file-4")
	checkGoogleBearer(t, adc, "", "access-from-file-4")

	// A workload presented by the caller must be revalidated as its own
	// expiry approaches, even when STS issued a longer-lived access token.
	header, err := newGoogle(config.Provider{Type: "gemini", Auth: config.ProviderAuth{Mode: "oidc_exchange", TokenURL: sts.URL, Audience: audience, SubjectTokenHeader: "X-Workload"}})
	if err != nil {
		t.Fatal(err)
	}
	claims := fmt.Sprintf(`{"exp":%d}`, time.Now().Add(30*time.Second).Unix())
	assertion := "header." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".signature"
	checkGoogleBearer(t, header, assertion, "access-"+assertion+"-5")
	checkGoogleBearer(t, header, assertion, "access-"+assertion+"-6")
}

func TestGCPMetadata(t *testing.T) {
	// Google's metadata SDK caches OnGCE and project ID process-wide. Run
	// discovery in isolation so this fixture cannot affect other ADC tests.
	if os.Getenv("AGENTGW_TEST_METADATA") == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestGCPMetadata$")
		cmd.Env = append(os.Environ(), "AGENTGW_TEST_METADATA=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("metadata test: %v\n%s", err, out)
		}
		return
	}
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			t.Error("missing metadata request header")
		}
		w.Header().Set("Metadata-Flavor", "Google")
		switch r.URL.Path {
		case "/computeMetadata/v1/project/project-id":
			fmt.Fprint(w, "test-project")
		case "/computeMetadata/v1/instance/service-accounts/default/token":
			if r.URL.Query().Get("scopes") != "scope-a,scope-b" {
				t.Error("ADC scopes not sent to metadata service")
			}
			fmt.Fprintf(w, `{"access_token":"metadata-%d","expires_in":3600,"token_type":"Bearer"}`, calls.Add(1))
		default:
			http.NotFound(w, r)
		}
	}))
	defer s.Close()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	t.Setenv("HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(s.URL, "http://"))
	g, err := newGoogle(config.Provider{Auth: config.ProviderAuth{Mode: "gcp_adc", Scopes: []string{"scope-a", "scope-b"}}})
	if err != nil {
		t.Fatal(err)
	}
	checkGoogleBearer(t, g, "", "metadata-1")
	checkGoogleBearer(t, g, "", "metadata-1")
}
