package rogercli

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/joshpearce/roger/internal/api"
	"github.com/joshpearce/roger/internal/intents"
	"github.com/joshpearce/roger/internal/sealed"
	"github.com/joshpearce/roger/internal/wire"
	"github.com/spf13/cobra"
)

type secretOptions struct {
	directory                 bool
	vault, reason, name, item string
	timeout                   time.Duration
	bindings                  []secretBinding
	command                   []string
}
type secretBinding struct {
	variable, field string
	file            bool
}

var envPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var itemPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func secretCommand(command string, o *secretOptions) *cobra.Command {
	c := &cobra.Command{Use: command, ValidArgsFunction: cobra.NoFileCompletions}
	switch command {
	case "exec":
		c.Short = "Run a command with fields from an approved item"
		c.Use += " ITEM-ID -- COMMAND..."
		c.Example = "roger secrets exec item-01 --vault infra --name 'Example item' --env SERVICE_TOKEN=credential -- ./deploy"
	case "vaults":
		o.directory = true
		c.Short = "List Roger vault entry IDs configured on the phone"
		c.Long = "List configured Roger vault entry IDs. Tap the notification or open Roger on the phone for an automatic response."
		c.Example = "roger secrets vaults"
	case "list":
		c.Short = "List item IDs, names and categories in a vault"
		c.Example = "roger secrets list --reason 'Find a deployment item'"
	}
	flags := c.Flags()
	if !o.directory {
		flags.StringVar(&o.vault, "vault", "", "Roger vault entry ID (optional with one configured vault)")
	}
	flags.StringVar(&o.reason, "reason", "", "requester-supplied reason")
	flags.DurationVar(&o.timeout, "timeout", 300*time.Second, "request lifetime")
	var envs, files []string
	if command == "exec" {
		flags.StringVar(&o.name, "name", "", "exact reviewed item name")
		flags.StringArrayVar(&envs, "env", nil, "VAR=FIELD (repeatable)")
		flags.StringArrayVar(&files, "file", nil, "VAR=FIELD (repeatable)")
	}
	c.Args = func(cmd *cobra.Command, args []string) error {
		before := cmd.ArgsLenAtDash()
		if before < 0 {
			before = len(args)
		}
		if command == "exec" {
			if before != 1 || !itemPattern.MatchString(args[0]) {
				return errors.New("supply ITEM-ID and -- before COMMAND")
			}
			o.item = args[0]
			o.command = append([]string(nil), args[1:]...)
		} else {
			o.command = args
		}
		if o.timeout < 30*time.Second || o.timeout > 300*time.Second || o.timeout%time.Second != 0 {
			return errors.New("timeout must be 30 to 300 whole seconds")
		}
		if !validRequestText(o.reason) {
			return errors.New("invalid --reason")
		}
		if cmd.Flags().Changed("vault") && !idPattern.MatchString(o.vault) {
			return errors.New("invalid --vault")
		}
		if command != "exec" {
			if len(o.command) != 0 {
				return fmt.Errorf("%s takes no arguments", command)
			}
			return nil
		}
		if !validRequestText(o.name) {
			return errors.New("invalid --name")
		}
		if o.name == "" || len(o.command) == 0 || len(envs)+len(files) == 0 {
			return errors.New("exec requires --name, bindings and -- COMMAND")
		}
		seen := map[string]bool{}
		for _, group := range []struct {
			values []string
			file   bool
		}{{envs, false}, {files, true}} {
			for _, value := range group.values {
				variable, field, ok := strings.Cut(value, "=")
				if !ok || !envPattern.MatchString(variable) || field == "" || seen[variable] {
					return errors.New("invalid or duplicate binding")
				}
				seen[variable] = true
				o.bindings = append(o.bindings, secretBinding{variable: variable, field: field, file: group.file})
			}
		}
		return nil
	}
	return c
}

func secretFields(r api.SecretRequest, audience string) wire.SecretIntentFields {
	return wire.SecretIntentFields{RequestID: r.RequestID, Audience: audience, RequesterID: r.RequesterID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Reason: r.Reason, HostID: r.HostID, RecipientKey: r.RecipientKey, ItemID: r.ItemID, ItemName: r.ItemName}
}

func secretRequest(ctx context.Context, c config, root string, o secretOptions, out, stderr io.Writer, client *brokerClient) int {
	fail := func(code int, err error) int { _, _ = fmt.Fprintln(stderr, "roger:", err); return code }
	vault := o.vault
	if o.directory {
		vault = wire.VaultDirectory
	} else if vault == "" {
		vault = wire.OnlyVault
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fail(1, errors.New("recipient key generation failed"))
	}
	// X25519 private material never enters disk or an environment. Discard this
	// request-scoped key on all exits; crypto/ecdh owns its internal key storage.
	defer func() { key = nil }()
	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return fail(1, errors.New("request ID generation failed"))
	}
	now := uint64(time.Now().Unix())
	r := api.SecretRequest{V: 1, RequestID: hex.EncodeToString(id[:]), RequesterID: c.RequesterID, CreatedAt: now, ExpiresAt: now + uint64(o.timeout/time.Second), Reason: o.reason, HostID: vault, RecipientKey: key.PublicKey().Bytes()}
	if o.item != "" {
		r.ItemID = &o.item
		r.ItemName = &o.name
	}
	r.Operation = r.ExpectedOperation()
	intent, err := intents.Secret(r, c.BrokerURL)
	if err != nil {
		return fail(1, errors.New("invalid secret request metadata"))
	}
	sig, err := client.signer.Sign(rand.Reader, intent.Message())
	if err != nil {
		return fail(1, errors.New("intent signing failed"))
	}
	r.IntentSignature = sig.Blob
	body, err := json.Marshal(r)
	if err != nil {
		return fail(1, errors.New("request encoding failed"))
	}
	if _, err = fmt.Fprintln(stderr, "Request:", r.RequestID); err != nil {
		return 1
	}
	wait, cancel := context.WithDeadline(ctx, time.Unix(int64(r.ExpiresAt), 0))
	defer cancel()
	state, code, err := waitForDecision(wait, client, request{RequestID: r.RequestID}, body)
	if err != nil {
		return fail(code, err)
	}
	if state.CreatedAt != r.CreatedAt || state.ExpiresAt != r.ExpiresAt {
		return fail(5, errors.New("mismatched broker times"))
	}
	switch state.State {
	case "denied":
		_, _ = fmt.Fprintln(stderr, "roger: denied:", safeText(state.DenialCode))
		if state.DenialReason != nil {
			_, _ = fmt.Fprintln(stderr, "Text from the approver:\n"+safeText(*state.DenialReason))
		}
		return 2
	case "expired":
		return fail(3, errors.New("request expired"))
	case "released":
	default:
		return fail(5, errors.New("unexpected broker state"))
	}
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(state.SealedResult)
	if err != nil || base64.StdEncoding.EncodeToString(ciphertext) != state.SealedResult {
		return fail(4, sealed.ErrInvalid)
	}
	plaintext, err := sealed.Open(ciphertext, secretFields(r, c.BrokerURL), key)
	key = nil
	if err != nil {
		return fail(4, sealed.ErrInvalid)
	}
	defer clear(plaintext)
	if o.item == "" {
		if o.directory {
			err = validateVaultDirectory(plaintext)
		} else {
			err = validateSecretList(plaintext)
		}
		if err != nil {
			return fail(4, err)
		}
		if _, err = out.Write(plaintext); err != nil {
			return 1
		}
		return 0
	}
	item, err := validateSecretItem(plaintext, o.item, o.name)
	if err != nil {
		return fail(4, err)
	}
	defer func() {
		for i := range item.Fields {
			item.Fields[i].Value = ""
		}
		item.Notes = ""
	}()
	values, err := resolveBindings(item, o.bindings)
	if err != nil {
		return fail(4, err)
	}
	defer func() {
		for _, v := range values {
			clear(v)
		}
	}()
	digest := sha256.Sum256(ciphertext)
	if _, err = fmt.Fprintf(stderr, "Item: %s\nReviewed name: %s\nSealed SHA256: %x\n", o.item, safeText(o.name), digest); err != nil {
		return 1
	}
	return runSecretCommand(ctx, root, r.RequestID, o, values, out, stderr)
}
func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return '\ufffd'
		}
		return r
	}, s)
}

type secretOverview struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
}
type secretField struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Type    string `json:"type"`
	Section string `json:"section"`
	Value   string `json:"value"`
}
type secretItem struct {
	V      int            `json:"v"`
	Item   secretOverview `json:"item"`
	Notes  string         `json:"notes"`
	Fields []secretField  `json:"fields"`
}

var errSecretPlaintext = errors.New("invalid secret plaintext or field binding")

// Validate presence and non-null values as well as types, duplicate members and
// exact allowed keys. api.Decode alone allows omitted zero-valued members.
func required(data []byte, names ...string) error {
	var m map[string]json.RawMessage
	if json.Unmarshal(data, &m) != nil || len(m) != len(names) {
		return errSecretPlaintext
	}
	for _, n := range names {
		v, ok := m[n]
		if !ok || bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return errSecretPlaintext
		}
	}
	return nil
}
func validOverview(o secretOverview) bool { return itemPattern.MatchString(o.ID) && o.Category != "" }
func validateVaultDirectory(data []byte) error {
	var directory struct {
		V      int      `json:"v"`
		Vaults []string `json:"vaults"`
	}
	if api.Decode(data, &directory) != nil || required(data, "v", "vaults") != nil || directory.V != 1 {
		return errSecretPlaintext
	}
	for i, id := range directory.Vaults {
		if !idPattern.MatchString(id) || (i > 0 && id <= directory.Vaults[i-1]) {
			return errSecretPlaintext
		}
	}
	return nil
}

func validateSecretList(data []byte) error {
	var list struct {
		V     int              `json:"v"`
		Items []secretOverview `json:"items"`
	}
	if api.Decode(data, &list) != nil || required(data, "v", "items") != nil || list.V != 1 {
		return errSecretPlaintext
	}
	var raw struct {
		Items []json.RawMessage `json:"items"`
	}
	if json.Unmarshal(data, &raw) != nil {
		return errSecretPlaintext
	}
	seen := map[string]bool{}
	for i, o := range list.Items {
		if !validOverview(o) || seen[o.ID] || required(raw.Items[i], "id", "name", "category") != nil {
			return errSecretPlaintext
		}
		seen[o.ID] = true
	}
	return nil
}
func validateSecretItem(data []byte, id, name string) (secretItem, error) {
	var item secretItem
	if api.Decode(data, &item) != nil || required(data, "v", "item", "notes", "fields") != nil || item.V != 1 || !validOverview(item.Item) || item.Item.ID != id || item.Item.Name != name {
		return secretItem{}, errSecretPlaintext
	}
	var raw struct {
		Item   json.RawMessage   `json:"item"`
		Fields []json.RawMessage `json:"fields"`
	}
	if json.Unmarshal(data, &raw) != nil || required(raw.Item, "id", "name", "category") != nil {
		return secretItem{}, errSecretPlaintext
	}
	seen := map[string]bool{}
	for i, f := range item.Fields {
		if f.ID == "" || f.Type == "" || f.Type == "Totp" || seen[f.ID] || required(raw.Fields[i], "id", "label", "type", "section", "value") != nil {
			return secretItem{}, errSecretPlaintext
		}
		seen[f.ID] = true
	}
	return item, nil
}
func resolveBindings(item secretItem, bindings []secretBinding) ([][]byte, error) {
	result := make([][]byte, 0, len(bindings))
	ok := false
	defer func() {
		if !ok {
			for _, v := range result {
				clear(v)
			}
		}
	}()
	for _, b := range bindings {
		index := -1
		for i, f := range item.Fields {
			if f.ID == b.field {
				index = i
				break
			}
		}
		if index < 0 {
			for i, f := range item.Fields {
				if f.Label == b.field {
					if index >= 0 {
						return nil, errSecretPlaintext
					}
					index = i
				}
			}
		}
		if index < 0 || (!b.file && strings.ContainsRune(item.Fields[index].Value, 0)) {
			return nil, errSecretPlaintext
		}
		result = append(result, []byte(item.Fields[index].Value))
	}
	ok = true
	return result, nil
}
