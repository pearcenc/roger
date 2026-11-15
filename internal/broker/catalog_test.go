package broker

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/joshpearce/roger/internal/api"
	"golang.org/x/crypto/ssh"
)

const catalogPath = "/v1/catalogs/test-vault"
const catalogBody = `{"v":1,"items":[{"id":"first","name":"PRIVATE CATALOG NAME","category":"Login"},{"id":"second","name":"PRIVATE CATALOG NAME","category":"ApiCredentials"}]}`

func enableCatalog(t *testing.T) *testBroker {
	t.Helper()
	b := secretBroker(t)
	b.config.Discovery.Enabled = true
	b.server.config.Discovery.Enabled = true
	return b
}

func TestCatalogPersistenceReplacementDisableRemovalAndPrivacy(t *testing.T) {
	b := enableCatalog(t)
	requireCode(t, b.call(t, b.requester, "GET", catalogPath, nil), 404)
	requireCode(t, b.call(t, b.phone, "PUT", catalogPath, []byte(catalogBody)), 200)
	response := b.call(t, b.requester, "GET", catalogPath, nil)
	requireCode(t, response, 200)
	var first api.PublishedCatalog
	if err := api.Decode(response.Body.Bytes(), &first); err != nil || first.HostID != "test-vault" || first.PublishedAt != 1000 || len(first.Items) != 2 || first.Items[0].Name != first.Items[1].Name {
		t.Fatal("incomplete snapshot", err)
	}
	restartBroker(t, b)
	replayed := b.call(t, b.requester, "GET", catalogPath, nil)
	requireCode(t, replayed, 200)
	if replayed.Body.String() != response.Body.String() {
		t.Fatal("restart changed catalog")
	}
	for _, body := range []string{
		`{"v":1,"items":null}`, `{"v":1}`, `{"v":2,"items":[]}`, `{"v":1,"items":[],"items":[]}`,
		`{"v":1,"items":[{"id":"first","name":"","category":"Login","notes":"ROGER-CANARY-value"}]}`,
		`{"v":1,"items":[{"id":"first","name":"","category":"Login"},{"id":"first","name":"","category":"Login"}]}`,
		`{"v":1,"items":[{"id":"first","name":null,"category":"Login"}]}`,
		`{"v":1,"items":[{"id":"first","category":"Login"}]}`,
		`{"v":1,"items":[{"id":"first","name":"` + strings.Repeat("x", api.MaxCatalogBytes) + `","category":"Login"}]}`,
	} {
		requireCode(t, b.call(t, b.phone, "PUT", catalogPath, []byte(body)), 400)
		if got := b.call(t, b.requester, "GET", catalogPath, nil); got.Body.String() != response.Body.String() {
			t.Fatal("invalid replacement changed snapshot")
		}
	}
	b.server.config.Discovery.Enabled = false
	requireCode(t, b.call(t, b.phone, "PUT", catalogPath, []byte(`{"v":1,"items":[]}`)), 403)
	requireCode(t, b.call(t, b.requester, "GET", catalogPath, nil), 403)
	b.server.config.Discovery.Enabled = true
	if got := b.call(t, b.requester, "GET", catalogPath, nil); got.Body.String() != response.Body.String() {
		t.Fatal("disabling discovery erased catalog")
	}
	b.clock.Store(1001)
	requireCode(t, b.call(t, b.phone, "PUT", catalogPath, []byte(`{"v":1,"items":[]}`)), 200)
	var empty api.PublishedCatalog
	got := b.call(t, b.requester, "GET", catalogPath, nil)
	if api.Decode(got.Body.Bytes(), &empty) != nil || empty.PublishedAt != 1001 || empty.Items == nil || len(empty.Items) != 0 || empty.Digest == first.Digest {
		t.Fatal("empty vault did not atomically replace")
	}
	b.server.config.Discovery.Enabled = false
	requireCode(t, b.call(t, b.phone, "DELETE", catalogPath, nil), 200)
	b.server.config.Discovery.Enabled = true
	requireCode(t, b.call(t, b.requester, "GET", catalogPath, nil), 404)
	for _, text := range []string{"PRIVATE CATALOG NAME", "ROGER-CANARY-value", "ApiCredentials"} {
		if strings.Contains(b.logs.String(), text) {
			t.Fatal("metadata leaked into audit")
		}
	}
	events := auditEvents(t, b.logs.String(), "catalog.metadata.published")
	if len(events) != 2 || events[0]["catalogDigest"] != first.Digest || events[0]["itemCount"] != float64(2) {
		t.Fatal("publication audit mismatch", events)
	}
	var requests int
	if err := b.store.read.QueryRowContext(t.Context(), "SELECT count(*) FROM requests").Scan(&requests); err != nil || requests != 0 {
		t.Fatal("discovery created an approval", err)
	}
}

func TestCatalogCurrentRouteGrantAndRevocation(t *testing.T) {
	for _, mode := range []string{"grant", "route", "revoked", "uploader"} {
		t.Run(mode, func(t *testing.T) {
			b := enableCatalog(t)
			requireCode(t, b.call(t, b.phone, "PUT", catalogPath, []byte(catalogBody)), 200)
			requireCode(t, b.call(t, b.requester, "PUT", catalogPath, []byte(catalogBody)), 403)
			requireCode(t, b.call(t, b.requester, "DELETE", catalogPath, nil), 403)
			requireCode(t, b.call(t, b.requester, "GET", catalogPath+"/status", nil), 403)
			requireCode(t, b.call(t, b.phone, "GET", catalogPath, nil), 403)
			phone := ssh.FingerprintSHA256(b.phone.signer.PublicKey())
			var err error
			switch mode {
			case "grant":
				_, err = b.store.write.ExecContext(t.Context(), "UPDATE requester_enrollments SET hosts='[]' WHERE id='secret-agent'")
			case "route":
				h := b.server.registry.Hosts["test-vault"]
				h.CAFingerprint = ssh.FingerprintSHA256(makeKey(t, true).signer.PublicKey())
				b.server.registry.Hosts[h.ID] = h
			case "revoked":
				_, err = b.store.write.ExecContext(t.Context(), "UPDATE phones SET revoked=1 WHERE id=?", phone)
			case "uploader":
				_, err = b.store.write.ExecContext(t.Context(), "UPDATE metadata_catalogs SET phone_id='other' WHERE host_id='test-vault'")
			}
			if mode == "uploader" {
				// The FK must prevent orphaned uploader records. A retained
				// snapshot from a different registered uploader is inaccessible.
				if err == nil {
					t.Fatal("orphan uploader accepted")
				}
				other := makeKey(t, true)
				_, err = b.store.write.ExecContext(t.Context(), "INSERT INTO phones(id,transport_key,ca_fingerprint,ca_key,registration) VALUES (?,?,?,?,?)", ssh.FingerprintSHA256(other.signer.PublicKey()), other.signer.PublicKey().Marshal(), "different-ca", []byte{}, []byte{})
				if err == nil {
					_, err = b.store.write.ExecContext(t.Context(), "UPDATE metadata_catalogs SET phone_id=?", ssh.FingerprintSHA256(other.signer.PublicKey()))
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			want := 403
			if mode == "uploader" {
				want = 404
			}
			requireCode(t, b.call(t, b.requester, "GET", catalogPath, nil), want)
			if mode == "route" {
				requireCode(t, b.call(t, b.phone, "PUT", catalogPath, []byte(catalogBody)), 403)
			}
			if mode == "revoked" {
				requireCode(t, b.call(t, b.phone, "PUT", catalogPath, []byte(catalogBody)), 401)
			}
		})
	}
}

func TestCatalogFailedTransactionPreservesSnapshot(t *testing.T) {
	b := enableCatalog(t)
	requireCode(t, b.call(t, b.phone, "PUT", catalogPath, []byte(catalogBody)), 200)
	before := b.call(t, b.requester, "GET", catalogPath, nil).Body.String()
	if _, err := b.store.write.ExecContext(t.Context(), `CREATE TRIGGER reject_catalog BEFORE UPDATE ON metadata_catalogs BEGIN SELECT RAISE(ABORT,'synthetic failure'); END`); err != nil {
		t.Fatal(err)
	}
	requireCode(t, b.call(t, b.phone, "PUT", catalogPath, []byte(`{"v":1,"items":[]}`)), 500)
	if got := b.call(t, b.requester, "GET", catalogPath, nil); got.Body.String() != before {
		t.Fatal("failed commit changed catalog")
	}
	if len(auditEvents(t, b.logs.String(), "catalog.metadata.published")) != 1 {
		t.Fatal("failed transaction audited as success")
	}
	status := b.call(t, b.phone, "GET", catalogPath+"/status", nil)
	var value api.CatalogStatus
	if json.Unmarshal(status.Body.Bytes(), &value) != nil || value.PublishedAt == nil || strings.Contains(status.Body.String(), "PRIVATE CATALOG") {
		t.Fatal("status exposed metadata or lost timestamp")
	}
}
