package rogercli

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/joshpearce/roger/internal/api"
)

var errSelectVault = errors.New("select one available vault with --vault")

func availableVault(ctx context.Context, client *brokerClient, selected string) (string, error) {
	var hosts api.Hosts
	if err := client.call(ctx, http.MethodGet, "/v1/hosts", nil, &hosts); err != nil {
		return "", err
	}
	if hosts.V != 1 {
		return "", errors.New("invalid discovery version")
	}
	vault, count := "", 0
	for _, h := range hosts.Hosts {
		if h.Kind == "vault" && (selected == "" || selected == h.ID) {
			vault = h.ID
			count++
		}
	}
	if count != 1 || !idPattern.MatchString(vault) {
		return "", errSelectVault
	}
	return vault, nil
}

func discoverCatalog(ctx context.Context, args []string, out, stderr io.Writer, client *brokerClient) int {
	fail := func(err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return 1 }
	flags := flag.NewFlagSet("secrets discover", flag.ContinueOnError)
	flags.SetOutput(stderr)
	vault := flags.String("vault", "", "vault entry ID")
	if err := flags.Parse(args); err != nil {
		return fail(err)
	}
	if flags.NArg() != 0 || (*vault != "" && !idPattern.MatchString(*vault)) {
		return fail(errors.New("use secrets discover [--vault VAULT]"))
	}
	host, err := availableVault(ctx, client, *vault)
	if err != nil {
		return fail(err)
	}
	var catalog api.PublishedCatalog
	if err = client.call(ctx, http.MethodGet, "/v1/catalogs/"+host, nil, &catalog); err != nil {
		return fail(err)
	}
	if catalog.V != 1 || catalog.HostID != host || catalog.PublishedAt == 0 || catalog.PublishedAt > math.MaxInt64 || catalog.Items == nil {
		return fail(errors.New("invalid published catalog"))
	}
	p := api.CatalogPublication{V: 1, Items: catalog.Items}
	body, err := json.Marshal(p)
	if err != nil {
		return fail(errors.New("invalid published catalog"))
	}
	if _, err = api.DecodeCatalog(body); err != nil {
		return fail(errors.New("invalid published catalog"))
	}
	hash := sha256.Sum256(body)
	if catalog.Digest != "SHA256:"+base64.RawStdEncoding.EncodeToString(hash[:]) {
		return fail(errors.New("invalid catalog digest"))
	}
	if _, err = fmt.Fprintf(stderr, "Last published snapshot: %s. Changes require explicit publication on the phone.\n", time.Unix(int64(catalog.PublishedAt), 0).UTC().Format(time.RFC3339)); err != nil {
		return 1
	}
	if err = json.NewEncoder(out).Encode(catalog); err != nil {
		return 1
	}
	return 0
}
