package rogercli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
)

func TestDiscoveryReadsPublishedSnapshotWithoutApprovals(t *testing.T) {
	for _, mode := range []string{"success", "empty", "missing", "disabled", "forbidden", "wrong-host", "digest", "extra", "null", "missing-name"} {
		t.Run(mode, func(t *testing.T) {
			_, c := testConfig(t)
			if err := identity(c, io.Discard); err != nil {
				t.Fatal(err)
			}
			calls := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Method != "GET" || r.Header.Get("Authorization") == "" {
					t.Error("discovery must be authenticated and read-only")
				}
				if r.URL.Path == "/v1/hosts" {
					_, _ = io.WriteString(w, `{"v":1,"manifestDigest":"x","hosts":[{"id":"vault","name":"Vault","kind":"vault"}]}`)
					return
				}
				if r.URL.Path != "/v1/catalogs/vault" {
					t.Error("discovery requested an approval or another route")
					w.WriteHeader(500)
					return
				}
				if status := map[string]int{"missing": 404, "disabled": 403, "forbidden": 403}[mode]; status != 0 {
					w.WriteHeader(status)
					_ = json.NewEncoder(w).Encode(api.Error{Error: api.ErrorDetail{Code: "catalog_unavailable", Message: "catalog_unavailable"}})
					return
				}
				p := api.CatalogPublication{V: 1, Items: []api.CatalogItem{{ID: "item", Name: "Published name", Category: "Login"}}}
				if mode == "empty" {
					p.Items = []api.CatalogItem{}
				}
				body, _ := json.Marshal(p)
				hash := sha256.Sum256(body)
				catalog := api.PublishedCatalog{V: 1, HostID: "vault", PublishedAt: 1000, Digest: "SHA256:" + base64.RawStdEncoding.EncodeToString(hash[:]), Items: p.Items}
				if mode == "wrong-host" {
					catalog.HostID = "different"
				}
				if mode == "digest" {
					catalog.Digest = "invalid"
				}
				response, _ := json.Marshal(catalog)
				if mode == "extra" {
					response = bytes.Replace(response, []byte(`"v":1`), []byte(`"v":1,"notes":"ROGER-CANARY-secret"`), 1)
				}
				if mode == "null" {
					response = bytes.Replace(response, []byte(`"name":"Published name"`), []byte(`"name":null`), 1)
				}
				if mode == "missing-name" {
					response = bytes.Replace(response, []byte(`"name":"Published name",`), nil, 1)
				}
				_, _ = w.Write(response)
			}))
			defer server.Close()
			c.BrokerURL = server.URL
			client, err := newBrokerClient(c)
			if err != nil {
				t.Fatal(err)
			}
			client.client = server.Client()
			var out, stderr bytes.Buffer
			code := secretsWithClient(t.Context(), c, t.TempDir(), []string{"discover"}, &out, &stderr, client)
			if calls != 2 {
				t.Fatal("discovery made unexpected calls", calls)
			}
			if mode == "success" || mode == "empty" {
				if code != 0 || !strings.Contains(stderr.String(), "Last published snapshot") {
					t.Fatal("missing snapshot result", code, stderr.String())
				}
				var result api.PublishedCatalog
				if api.Decode(out.Bytes(), &result) != nil || result.PublishedAt != 1000 {
					t.Fatal("invalid catalog output")
				}
			} else if code == 0 || out.Len() != 0 || strings.Contains(stderr.String(), "ROGER-CANARY") {
				t.Fatal("bad catalog accepted or reflected", code)
			}
		})
	}
}
