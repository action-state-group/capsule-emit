// SPDX-License-Identifier: Apache-2.0

package ucp

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/action-state-group/capsule-emit/go/store/adapter"
	"github.com/action-state-group/capsule-emit/go/store/adapter/internal/ijson"
)

// The agent-action-capsule UCP extension example, copied byte for byte:
// schemas/examples/ucp-extension/ into testdata/ucp-extension/examples/ and
// vectors/ucp-extension/ into testdata/ucp-extension/vectors/ (its own
// SHA256SUMS is vectors/SHA256SUMS). testdata/ucp-extension/SHA256SUMS lists
// every copied file and is this repository's.
//
// Pinned to agent-action-capsule main 21aa20ba (#805, docs/interop/ucp-extension.md).
const (
	aacUCPExtCommit     = "21aa20ba"
	aacUCPExtSumsSHA256 = "b2e184c26bebd87fdce586429262f56bf9e474c9adb23b6597e075bffc414e05"
)

const extDir = "testdata/ucp-extension"

func extFile(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(extDir, filepath.FromSlash(rel)))
	require.NoError(t, err)
	return b
}

func parseJSON(t testing.TB, b []byte) any {
	t.Helper()
	v, err := ijson.Parse(b)
	require.NoError(t, err)
	return v
}

func copyJSON(t testing.TB, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return parseJSON(t, b)
}

func rawJSON(t testing.TB, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestExtensionFixturesPinned(t *testing.T) {
	sums := extFile(t, "SHA256SUMS")
	s := sha256.Sum256(sums)
	require.Equal(t, aacUCPExtSumsSHA256, hex.EncodeToString(s[:]), "SHA256SUMS is not the one pinned at %s", aacUCPExtCommit)
	lines := strings.Split(strings.TrimSpace(string(sums)), "\n")
	require.Len(t, lines, 18)
	for _, line := range lines {
		want, name, _ := strings.Cut(line, "  ")
		got := sha256.Sum256(extFile(t, name))
		assert.Equal(t, want, hex.EncodeToString(got[:]), name)
	}
	// Every file on disk is listed.
	n := 0
	require.NoError(t, filepath.WalkDir(extDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() != "SHA256SUMS" {
			n++
		}
		return err
	}))
	assert.Equal(t, len(lines), n)
	// The vectors' own sums hold.
	for _, line := range strings.Split(strings.TrimSpace(string(extFile(t, "vectors/SHA256SUMS"))), "\n") {
		want, name, _ := strings.Cut(line, "  ")
		got := sha256.Sum256(extFile(t, "vectors/"+name))
		assert.Equal(t, want, hex.EncodeToString(got[:]), "vectors/"+name)
	}
}

// elWorld is the example's inputs, copied so a test can change one.
type elWorld struct {
	profile   map[string]any
	pinOrig   string
	capsules  map[string]any
	terms     map[string]any
	mandate   string
	held      map[string]any // the completed checkout (example 04)
	presented map[string]any // the checkout presented for consent (example 02)
	delivered map[string]any // order body of example 05
	returned  map[string]any // order body of example 06
}

func newWorld(t testing.TB) *elWorld {
	t.Helper()
	w := &elWorld{pinOrig: "https://shop.example", capsules: map[string]any{}, terms: map[string]any{}}
	w.profile = parseJSON(t, extFile(t, "examples/business-profile.json")).(map[string]any)
	manifest := parseJSON(t, extFile(t, "vectors/manifest.json")).(map[string]any)
	for uri, file := range manifest["served"].(map[string]any) {
		switch {
		case strings.HasPrefix(uri, "https://shop.example/records/"):
			w.capsules[uri] = parseJSON(t, extFile(t, "vectors/"+file.(string)))
		case strings.HasPrefix(uri, "https://shop.example/terms/"):
			w.terms[uri] = parseJSON(t, extFile(t, "vectors/"+file.(string)))
		}
	}
	w.mandate = parseJSON(t, extFile(t, "examples/03-complete-checkout-request.json")).(map[string]any)["ap2"].(map[string]any)["checkout_mandate"].(string)
	w.held = parseJSON(t, extFile(t, "examples/04-complete-checkout-response.json")).(map[string]any)
	w.presented = parseJSON(t, extFile(t, "examples/02-checkout-presented-response.json")).(map[string]any)
	w.delivered = parseJSON(t, []byte(parseJSON(t, extFile(t, "examples/05-webhook-delivered.json")).(map[string]any)["body"].(string))).(map[string]any)
	w.returned = parseJSON(t, []byte(parseJSON(t, extFile(t, "examples/06-webhook-returned.json")).(map[string]any)["body"].(string))).(map[string]any)
	return w
}

func (w *elWorld) clone(t testing.TB) *elWorld {
	c := *w
	c.profile = copyJSON(t, w.profile).(map[string]any)
	c.capsules = copyJSON(t, w.capsules).(map[string]any)
	c.terms = copyJSON(t, w.terms).(map[string]any)
	c.held = copyJSON(t, w.held).(map[string]any)
	c.presented = copyJSON(t, w.presented).(map[string]any)
	c.delivered = copyJSON(t, w.delivered).(map[string]any)
	c.returned = copyJSON(t, w.returned).(map[string]any)
	return &c
}

func (w *elWorld) policy(t testing.TB, keyset bool) adapter.TrustPolicy {
	p := adapter.TrustPolicy{
		Pins:     map[string]string{PinKeysOrigin: w.pinOrig, PinProfileOrigin: w.pinOrig},
		KeySets:  map[string]json.RawMessage{KeySetName: rawJSON(t, w.profile), KeyProfile: rawJSON(t, w.profile)},
		Recorded: map[string]json.RawMessage{},
	}
	if w.capsules != nil {
		p.Recorded[RecordedCapsules] = rawJSON(t, w.capsules)
	}
	if w.terms != nil {
		p.Recorded[RecordedTermsFiles] = rawJSON(t, w.terms)
	}
	if w.mandate != "" {
		p.Recorded[RecordedMandate] = rawJSON(t, w.mandate)
	}
	if w.held != nil {
		p.Recorded[RecordedCheckout] = rawJSON(t, w.held)
	}
	return p
}

// elRows returns the extension's reports: the ones after the adapter's own.
func elRows(rs []adapter.PropertyResult) []adapter.PropertyResult {
	var out []adapter.PropertyResult
	for _, r := range rs {
		if strings.HasPrefix(r.DetailFields["check"], "ucp.evidence_link.") {
			out = append(out, r)
		}
	}
	return out
}

func rowOf(t testing.TB, rs []adapter.PropertyResult, check, target string) adapter.PropertyResult {
	t.Helper()
	for _, r := range rs {
		if r.DetailFields["check"] == check && r.DetailFields["target"] == target {
			return r
		}
	}
	t.Fatalf("no %s row for %q in %d rows", check, target, len(rs))
	return adapter.PropertyResult{}
}

func checkBody(t testing.TB, body any, policy adapter.TrustPolicy) []adapter.PropertyResult {
	return elRows(Adapter{}.Check(rawJSON(t, body), policy))
}

// webhookBytes replays an example's webhook as the HTTP request it describes,
// with the body string's original bytes.
func webhookBytes(t testing.TB, name string) []byte {
	t.Helper()
	ex := parseJSON(t, extFile(t, "examples/"+name)).(map[string]any)
	var b strings.Builder
	b.WriteString(ex["method"].(string) + " /webhooks/ucp/orders HTTP/1.1\r\nHost: platform.example\r\n")
	for _, k := range []string{"Content-Type", "UCP-Agent", "Content-Digest", "Signature-Input", "Signature"} {
		b.WriteString(k + ": " + ex["headers"].(map[string]any)[k].(string) + "\r\n")
	}
	b.WriteString("\r\n" + ex["body"].(string))
	return []byte(b.String())
}

// allPass fails the test for every row that is not PASS and names it.
func allPass(t *testing.T, rs []adapter.PropertyResult) {
	t.Helper()
	require.NotEmpty(t, rs)
	for _, r := range rs {
		assert.Equal(t, adapter.Pass, r.Status, "%s %v: %s", r.DetailFields["check"], r.DetailFields["target"], r.Detail)
	}
}

func TestExtensionExamples(t *testing.T) {
	w := newWorld(t)

	t.Run("the checkout presented for consent: member, mandate, terms", func(t *testing.T) {
		p := w.policy(t, true)
		rs := checkBody(t, w.presented, p)
		// The mandate signature is the one row this adapter cannot run.
		sig := rowOf(t, rs, PropELMandateSig, "")
		assert.Equal(t, adapter.NotChecked, sig.Status)
		var rest []adapter.PropertyResult
		for _, r := range rs {
			if r.DetailFields["check"] != PropELMandateSig {
				rest = append(rest, r)
			}
		}
		allPass(t, rest)
		assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELMandateMatch, "").Status)
		assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELTermsDocument, "terms").Status)
		assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELAttribution, "terms").Status)
		for _, r := range rs {
			assert.NotContains(t, r.DetailFields["check"], "authoriz")
		}
	})

	t.Run("the completed checkout", func(t *testing.T) {
		rs := checkBody(t, w.held, w.policy(t, true))
		assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELMember, "").Status)
		assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELMandateMatch, "").Status)
	})

	for _, tc := range []struct {
		name    string
		file    string
		records []string
	}{
		{"delivered", "05-webhook-delivered.json", []string{"fulfillment_event/evt_2"}},
		{"returned", "06-webhook-returned.json", []string{"fulfillment_event/evt_2", "adjustment/adj_1"}},
	} {
		t.Run("webhook "+tc.name+" with the held checkout", func(t *testing.T) {
			all := Adapter{}.Check(webhookBytes(t, tc.file), w.policy(t, true))
			for _, name := range []string{PropOrderSchema, PropWebhookCoverage, PropWebhookDigest, PropWebhookKey, PropWebhookSignature} {
				r, ok := adapter.FindCheck(all, name)
				require.True(t, ok, name)
				assert.Equal(t, adapter.Pass, r.Status, name)
			}
			rs := elRows(all)
			allPass(t, rs)
			assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELChain, "").Status)
			assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELDealCheckout, "deal").Status)
			assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELDealMandate, "deal").Status)
			for _, rec := range tc.records {
				assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELRecordEntry, rec).Status, rec)
				assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELAttribution, rec).Status, rec)
				assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELRecordDealLink, rec).Status, rec)
			}
		})
	}

	t.Run("without the checkout only records and links are verified", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held, w2.mandate = nil, ""
		rs := checkBody(t, w2.returned, w2.policy(t, true))
		assert.Equal(t, adapter.NotChecked, rowOf(t, rs, PropELChain, "").Status)
		assert.Equal(t, adapter.NotChecked, rowOf(t, rs, PropELDealCheckout, "deal").Status)
		assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELSignature, "deal").Status)
		assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELRecordEntry, "adjustment/adj_1").Status)
		assert.Equal(t, adapter.Pass, rowOf(t, rs, PropELRecordDealLink, "adjustment/adj_1").Status)
		for _, r := range rs {
			assert.Contains(t, []adapter.Status{adapter.Pass, adapter.NotChecked}, r.Status, "%s %v", r.DetailFields["check"], r.DetailFields["target"])
			assert.NotContains(t, r.DetailFields["check"], "mandate_match")
		}
	})

	t.Run("the example's other files", func(t *testing.T) {
		// 01: the request half's buyer_card is well formed and is the card the vectors hold.
		req := parseJSON(t, extFile(t, "examples/01-create-checkout-request.json")).(map[string]any)
		card := req[ExtensionMember].(map[string]any)["buyer_card"]
		assert.Empty(t, cardProblem(card))
		d, err := canonical.JSONDigest(parseJSON(t, extFile(t, "vectors/buyer-card.json")))
		require.NoError(t, err)
		assert.Equal(t, card.(map[string]any)["digest"], d)
		// ard-entry: the commitment attestation's digest is that of the served octets.
		ard := parseJSON(t, extFile(t, "examples/ard-entry.json")).(map[string]any)
		att := ard["trustManifest"].(map[string]any)["attestations"].([]any)[0].(map[string]any)
		sum := sha256.Sum256(extFile(t, "vectors/commitment.json"))
		assert.Equal(t, "sha256:"+hex.EncodeToString(sum[:]), att["digest"])
		// platform-profile: it lists the extension without a config.
		plat := parseJSON(t, extFile(t, "examples/platform-profile.json")).(map[string]any)
		entry := plat["ucp"].(map[string]any)["capabilities"].(map[string]any)[ExtensionMember].([]any)[0].(map[string]any)
		assert.NotContains(t, entry, "config")
	})
}

func TestExtensionAbsentMemberChangesNothing(t *testing.T) {
	w := newWorld(t)
	co := copyJSON(t, w.held).(map[string]any)
	delete(co, ExtensionMember)
	p := w.policy(t, true)
	got := Adapter{}.Check(rawJSON(t, co), p)
	assert.Empty(t, elRows(got))
	// Today's rows are those of a checkout with no profile retained, byte for byte.
	assert.Equal(t, Adapter{}.Check(rawJSON(t, co), adapter.TrustPolicy{Pins: p.Pins, KeySets: map[string]json.RawMessage{KeySetName: p.KeySets[KeySetName]}}), got)
}

// status returns a row's status for the test's brevity.
func status(t testing.TB, rs []adapter.PropertyResult, check, target string) adapter.Status {
	return rowOf(t, rs, check, target).Status
}

func TestExtensionNegatives(t *testing.T) {
	w := newWorld(t)
	const rec = "fulfillment_event/evt_2"
	const adj = "adjustment/adj_1"
	dealURI := "https://shop.example/records/deal-7f3a1c.json"
	evtURI := "https://shop.example/records/deal-7f3a1c-evt_2.json"
	termsURI := "https://shop.example/records/terms-standing.json"
	docURI := "https://shop.example/terms/standing.json"

	order := func(w *elWorld) []adapter.PropertyResult { return checkBody(t, w.returned, w.policy(t, true)) }
	checkout := func(w *elWorld) []adapter.PropertyResult { return checkBody(t, w.presented, w.policy(t, true)) }
	capsuleOf := func(w *elWorld, uri string) map[string]any { return w.capsules[uri].(map[string]any) }

	t.Run("a record signed by a key not in record_kids is intact but not attributable", func(t *testing.T) {
		w2 := w.clone(t)
		pub := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
		keys := w2.profile["keys"].([]any)
		w2.profile["keys"] = append(keys, map[string]any{"kid": "other-2026", "kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub), "use": "sig"})
		cfg := w2.profile["ucp"].(map[string]any)["capabilities"].(map[string]any)[ExtensionMember].([]any)[0].(map[string]any)["config"].(map[string]any)
		cfg["record_kids"] = []any{"other-2026"}
		rs := order(w2)
		assert.Equal(t, adapter.Pass, status(t, rs, PropELSignature, rec))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELKeyID, rec))
		a := rowOf(t, rs, PropELAttribution, rec)
		assert.Equal(t, adapter.NotChecked, a.Status)
		assert.Contains(t, a.Detail, "signed by a key this profile does not name")
		// A requirement that rests on the attribution is not met.
		ev := adapter.Evaluate(rs, adapter.Requirement{ID: "merchant-record", Relation: adapter.IsTheCheck, DependsOn: []string{PropELAttribution}})
		assert.Equal(t, "UNKNOWN", ev.Status)
		assert.Equal(t, "not_evaluable", ev.Verdict)
	})

	t.Run("a record_kids key of another kind is passed over and attributes nothing", func(t *testing.T) {
		w2 := w.clone(t)
		cfg := w2.profile["ucp"].(map[string]any)["capabilities"].(map[string]any)[ExtensionMember].([]any)[0].(map[string]any)["config"].(map[string]any)
		cfg["record_kids"] = []any{"rfc7515-appendix-a3"}
		rs := order(w2)
		profile := rowOf(t, rs, PropELProfile, "")
		assert.Equal(t, adapter.Pass, profile.Status)
		assert.Contains(t, profile.Detail, `passed over: "rfc7515-appendix-a3" (kty "EC" crv "P-256" is not a record key type`)
		assert.Equal(t, adapter.Pass, status(t, rs, PropELSignature, rec))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELAttribution, rec))
	})

	t.Run("a capsule whose recomputed id differs", func(t *testing.T) {
		w2 := w.clone(t)
		capsuleOf(w2, evtURI)["action_id"] = "another"
		rs := order(w2)
		r := rowOf(t, rs, PropELCapsuleID, rec)
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "unresolved link")
		assert.Equal(t, adapter.Pass, status(t, rs, PropELCapsuleID, "deal"), "the other links are unaffected")
	})

	t.Run("a capsule not supplied is unresolved", func(t *testing.T) {
		w2 := w.clone(t)
		delete(w2.capsules, evtURI)
		rs := order(w2)
		r := rowOf(t, rs, PropELResolved, rec)
		assert.Equal(t, adapter.NotChecked, r.Status)
		assert.Contains(t, r.Detail, "unresolved")
	})

	t.Run("a record that differs from its snapshot entry", func(t *testing.T) {
		w2 := w.clone(t)
		w2.returned["adjustments"].([]any)[0].(map[string]any)["status"] = "pending"
		rs := order(w2)
		r := rowOf(t, rs, PropELRecordEntry, adj)
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "JSON digest of the entry")
		assert.Equal(t, adapter.Pass, status(t, rs, PropELRecordEntry, rec))
	})

	t.Run("a snapshot with no such entry", func(t *testing.T) {
		w2 := w.clone(t)
		w2.returned["adjustments"] = []any{}
		assert.Equal(t, adapter.Fail, status(t, order(w2), PropELRecordEntry, adj))
	})

	t.Run("a terms file that does not match response_digest", func(t *testing.T) {
		w2 := w.clone(t)
		w2.terms[docURI].(map[string]any)["terms"] = "changed"
		r := rowOf(t, checkout(w2), PropELTermsDocument, "terms")
		assert.Equal(t, adapter.Fail, r.Status)
	})

	t.Run("a reordered, re-spaced equal terms file passes", func(t *testing.T) {
		w2 := w.clone(t)
		// The same members, serialized in another order with other spacing, as
		// the caller's raw bytes.
		file := w.terms[docURI].(map[string]any)
		keys := make([]string, 0, len(file))
		for k := range file {
			keys = append(keys, k)
		}
		for i, j := 0, len(keys)-1; i < j; i, j = i+1, j-1 {
			keys[i], keys[j] = keys[j], keys[i]
		}
		var sb strings.Builder
		sb.WriteString("{\n")
		for i, k := range keys {
			kb, _ := json.Marshal(k)
			vb, _ := json.Marshal(file[k])
			sb.WriteString("   " + string(kb) + " :  " + string(vb))
			if i < len(keys)-1 {
				sb.WriteString(",\n")
			}
		}
		sb.WriteString("\n}\n")
		p := w2.policy(t, true)
		p.Recorded[RecordedTermsFiles] = rawJSON(t, map[string]json.RawMessage{docURI: json.RawMessage(sb.String())})
		rs := elRows(Adapter{}.Check(rawJSON(t, w2.presented), p))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELTermsDocument, "terms"))
	})

	t.Run("a terms file the caller did not supply is unresolved", func(t *testing.T) {
		w2 := w.clone(t)
		w2.terms = nil
		r := rowOf(t, checkout(w2), PropELTermsDocument, "terms")
		assert.Equal(t, adapter.NotChecked, r.Status)
		assert.Contains(t, r.Detail, "unresolved")
	})

	t.Run("a checkout member that changed between mandate and completion", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held[ExtensionMember].(map[string]any)["deal_id"] = "deal-other"
		r := rowOf(t, checkBody(t, w2.held, w2.policy(t, true)), PropELMandateMatch, "")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "mandate_scope_mismatch")
	})

	t.Run("a mandate of another checkout", func(t *testing.T) {
		w2 := w.clone(t)
		w2.presented["id"] = "chk_other"
		r := rowOf(t, checkout(w2), PropELMandateMatch, "")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "another checkout")
	})

	t.Run("no mandate, an unreadable one", func(t *testing.T) {
		w2 := w.clone(t)
		w2.mandate = ""
		assert.Equal(t, adapter.NotChecked, status(t, checkout(w2), PropELMandateMatch, ""))
		w2.mandate = "not-a-jws"
		assert.Equal(t, adapter.NotChecked, status(t, checkout(w2), PropELMandateMatch, ""))
	})

	t.Run("a profile from another origin is not used", func(t *testing.T) {
		w2 := w.clone(t)
		p := w2.policy(t, true)
		p.Pins[PinProfileOrigin] = "https://other.example"
		rs := elRows(Adapter{}.Check(rawJSON(t, w2.returned), p))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELProfile, ""))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELAttribution, rec))
	})

	t.Run("a webhook from another merchant than the profile", func(t *testing.T) {
		// The signed webhook names shop.example; the profile was retained from another origin.
		w2 := w.clone(t)
		p := w2.policy(t, true)
		p.Pins[PinProfileOrigin] = "https://other.example"
		rs := elRows(Adapter{}.Check(webhookBytes(t, "06-webhook-returned.json"), p))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELProfile, ""))
	})

	t.Run("a capsule whose key_id is rewritten", func(t *testing.T) {
		w2 := w.clone(t)
		other := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
		capsuleOf(w2, evtURI)["key_id"] = hex.EncodeToString(other)
		rs := order(w2)
		assert.Equal(t, adapter.Pass, status(t, rs, PropELSignature, rec), "the envelope itself still verifies")
		assert.Equal(t, adapter.Fail, status(t, rs, PropELKeyID, rec))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELAttribution, rec))
	})

	t.Run("a signature that does not verify is not the same as an unattributable one", func(t *testing.T) {
		w2 := w.clone(t)
		sig := capsuleOf(w2, evtURI)["signature"].(string)
		flipped := sig[:len(sig)-1] + map[bool]string{true: "1", false: "0"}[sig[len(sig)-1] == '0']
		capsuleOf(w2, evtURI)["signature"] = flipped
		rs := order(w2)
		assert.Equal(t, adapter.Fail, status(t, rs, PropELSignature, rec))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELAttribution, rec))
	})

	t.Run("records whose signatures and digests are right but come from another checkout", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held["id"] = "chk_other"
		w2.held["order"].(map[string]any)["id"] = "ord_other"
		rs := order(w2)
		assert.Equal(t, adapter.Pass, status(t, rs, PropELSignature, rec), "the records are intact")
		assert.Equal(t, adapter.Pass, status(t, rs, PropELRecordEntry, rec))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELChain, ""))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELDealCheckout, "deal"), "the deal capsule commits to a different checkout")
	})

	t.Run("a held checkout of another deal", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held[ExtensionMember].(map[string]any)["deal_id"] = "deal-other"
		r := rowOf(t, order(w2), PropELChain, "")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "deal_id")
	})

	t.Run("the deal capsule must commit to the mandate and cite the checkout's terms", func(t *testing.T) {
		w2 := w.clone(t)
		w2.mandate = "another mandate"
		assert.Equal(t, adapter.Fail, status(t, order(w2), PropELDealMandate, "deal"))
		w3 := w.clone(t)
		w3.held[ExtensionMember].(map[string]any)["terms"].(map[string]any)["digest"] = strings.Repeat("a", 64)
		assert.Equal(t, adapter.Fail, status(t, order(w3), PropELDealTerms, "deal"))
	})

	t.Run("a record that does not cite the deal capsule", func(t *testing.T) {
		w2 := w.clone(t)
		w2.returned[ExtensionMember].(map[string]any)["deal"].(map[string]any)["digest"] = strings.Repeat("b", 64)
		w2.capsules["https://shop.example/records/deal-7f3a1c.json"] = copyJSON(t, w.capsules[dealURI])
		rs := order(w2)
		assert.Equal(t, adapter.Fail, status(t, rs, PropELCapsuleID, "deal"))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELRecordDealLink, rec))
	})

	t.Run("a per-buyer reference on another origin is unresolved", func(t *testing.T) {
		w2 := w.clone(t)
		terms := w2.presented[ExtensionMember].(map[string]any)["terms"].(map[string]any)
		terms["digest"] = strings.Repeat("c", 64) // not the profile's sealed_terms: per-buyer
		terms["uri"] = "https://elsewhere.example/records/terms-buyer.json"
		terms["document_uri"] = "https://elsewhere.example/terms/buyer.json"
		w2.capsules["https://elsewhere.example/records/terms-buyer.json"] = w.capsules[termsURI]
		w2.terms["https://elsewhere.example/terms/buyer.json"] = w.terms[docURI]
		rs := checkout(w2)
		r := rowOf(t, rs, PropELTermsOrigin, "terms")
		assert.Equal(t, adapter.NotChecked, r.Status)
		assert.Contains(t, r.Detail, "unresolved")
		for _, x := range rs {
			assert.NotEqual(t, PropELResolved, x.DetailFields["check"], "the supplied bytes are not used")
		}
	})

	t.Run("a malformed member", func(t *testing.T) {
		w2 := w.clone(t)
		w2.held[ExtensionMember].(map[string]any)["terms"].(map[string]any)["digest"] = "XYZ"
		assert.Equal(t, adapter.Fail, status(t, checkBody(t, w2.held, w2.policy(t, true)), PropELMember, ""))
		w3 := w.clone(t)
		w3.held[ExtensionMember] = "x"
		assert.Equal(t, adapter.Fail, status(t, checkBody(t, w3.held, w3.policy(t, true)), PropELMember, ""))
		w4 := w.clone(t)
		w4.returned[ExtensionMember].(map[string]any)["records"] = append(w4.returned[ExtensionMember].(map[string]any)["records"].([]any), w.returned[ExtensionMember].(map[string]any)["records"].([]any)[0])
		assert.Equal(t, adapter.Fail, status(t, order(w4), PropELMember, ""))
	})

	t.Run("no profile retained: records verify but are not attributable", func(t *testing.T) {
		w2 := w.clone(t)
		p := w2.policy(t, true)
		delete(p.KeySets, KeyProfile)
		rs := elRows(Adapter{}.Check(rawJSON(t, w2.returned), p))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELProfile, ""))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELSignature, adj))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELAttribution, adj))
	})
}

func TestExtensionReviewCases(t *testing.T) {
	w := newWorld(t)
	const rec = "fulfillment_event/evt_2"
	profileCfg := func(w *elWorld) map[string]any {
		return w.profile["ucp"].(map[string]any)["capabilities"].(map[string]any)[ExtensionMember].([]any)[0].(map[string]any)["config"].(map[string]any)
	}

	t.Run("object or array ids do not panic and do not match", func(t *testing.T) {
		w2 := w.clone(t)
		w2.presented["id"] = map[string]any{"a": "b"}
		w2.held["id"] = map[string]any{"a": "b"}
		w2.held["order"] = map[string]any{"id": []any{"x"}}
		w2.returned["id"] = []any{"x"}
		w2.returned["checkout_id"] = map[string]any{"a": "b"}
		assert.NotPanics(t, func() {
			checkBody(t, w2.presented, w2.policy(t, true))
			rs := checkBody(t, w2.returned, w2.policy(t, true))
			assert.Equal(t, adapter.Fail, status(t, rs, PropELChain, ""))
		})
		w3 := w.clone(t)
		delete(w3.presented, "id")
		w3.mandate = "x.e30.y" // a payload without an id
		assert.Equal(t, adapter.Fail, status(t, checkBody(t, w3.presented, w3.policy(t, true)), PropELMandateMatch, ""))
	})

	t.Run("the chain is not shown by agreeing ids alone", func(t *testing.T) {
		w2 := w.clone(t)
		delete(w2.capsules, "https://shop.example/records/deal-7f3a1c.json")
		rs := checkBody(t, w2.returned, w2.policy(t, true))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELChain, ""))
		w3 := w.clone(t)
		w3.held["totals"] = []any{}
		assert.Equal(t, adapter.Fail, status(t, checkBody(t, w3.returned, w3.policy(t, true)), PropELChain, ""))
	})

	t.Run("an unauthenticated webhook gives no merchant origin", func(t *testing.T) {
		raw := webhookBytes(t, "06-webhook-returned.json")
		// Flip a byte of the signature.
		i := strings.Index(string(raw), "Signature: sig1=:") + len("Signature: sig1=:")
		bad := append([]byte(nil), raw...)
		bad[i] = map[bool]byte{true: 'B', false: 'A'}[bad[i] == 'A']
		all := Adapter{}.Check(bad, w.policy(t, true))
		sig, _ := adapter.FindCheck(all, PropWebhookSignature)
		require.Equal(t, adapter.Fail, sig.Status)
		rs := elRows(all)
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELProfile, ""))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELAttribution, rec))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELSignature, rec), "the capsules are still checked")
	})

	t.Run("a locator on a second endpoint origin of the profile is unresolved", func(t *testing.T) {
		w2 := w.clone(t)
		svc := w2.profile["ucp"].(map[string]any)["services"].(map[string]any)["dev.ucp.shopping"].([]any)
		w2.profile["ucp"].(map[string]any)["services"].(map[string]any)["dev.ucp.shopping"] = append(svc, map[string]any{"version": "2026-08-25", "transport": "rest", "endpoint": "https://elsewhere.example/ucp/v1"})
		terms := w2.presented[ExtensionMember].(map[string]any)["terms"].(map[string]any)
		terms["digest"] = strings.Repeat("c", 64)
		terms["uri"] = "https://elsewhere.example/records/terms-buyer.json"
		terms["document_uri"] = "https://elsewhere.example/terms/buyer.json"
		rs := checkBody(t, w2.presented, w2.policy(t, true))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELTermsOrigin, "terms"))
	})

	t.Run("without a bound profile a reference off the transaction origin is unresolved", func(t *testing.T) {
		w2 := w.clone(t)
		p := w2.policy(t, true)
		delete(p.KeySets, KeyProfile)
		terms := w2.presented[ExtensionMember].(map[string]any)["terms"].(map[string]any)
		terms["uri"] = "https://elsewhere.example/records/terms-standing.json"
		rs := elRows(Adapter{}.Check(rawJSON(t, w2.presented), p))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELTermsOrigin, "terms"))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELTermsDocument, "terms"))
	})

	t.Run("the create request's card-only member is valid; a bad card is not", func(t *testing.T) {
		req := parseJSON(t, extFile(t, "examples/01-create-checkout-request.json")).(map[string]any)
		rs := elRows(Adapter{}.Check(rawJSON(t, req), w.policy(t, true)))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELMember, ""))
		for _, mut := range []func(c map[string]any){
			func(c map[string]any) { delete(c, "expected_pin") },
			func(c map[string]any) { c["uri"] = "http://buyer.example/evidence" },
			func(c map[string]any) { delete(c, "uri") },
			func(c map[string]any) { c["form"] = "unlisted/1" },
		} {
			r2 := copyJSON(t, req).(map[string]any)
			mut(r2[ExtensionMember].(map[string]any)["buyer_card"].(map[string]any))
			assert.Equal(t, adapter.Fail, status(t, elRows(Adapter{}.Check(rawJSON(t, r2), w.policy(t, true))), PropELMember, ""))
		}
		empty := map[string]any{"id": "chk", ExtensionMember: map[string]any{}}
		assert.Equal(t, adapter.Fail, status(t, elRows(Adapter{}.Check(rawJSON(t, empty), w.policy(t, true))), PropELMember, ""))
	})

	t.Run("an order member before its deal capsule exists is valid", func(t *testing.T) {
		w2 := w.clone(t)
		m := w2.returned[ExtensionMember].(map[string]any)
		delete(m, "deal")
		m["records"] = []any{}
		rs := checkBody(t, w2.returned, w2.policy(t, true))
		assert.Equal(t, adapter.Pass, status(t, rs, PropELMember, ""))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELChain, ""))
	})

	t.Run("a profile without sealed_terms is refused", func(t *testing.T) {
		w2 := w.clone(t)
		delete(profileCfg(w2), "sealed_terms")
		assert.Equal(t, adapter.Fail, status(t, checkBody(t, w2.presented, w2.policy(t, true)), PropELProfile, ""))
	})

	t.Run("a deal capsule with a request_digest under a checkout without AP2", func(t *testing.T) {
		w2 := w.clone(t)
		delete(w2.held["ucp"].(map[string]any)["capabilities"].(map[string]any), ap2Capability)
		r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELDealRole, "deal")
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "request_digest")
	})

	t.Run("an entry id that appears twice names no single entry", func(t *testing.T) {
		w2 := w.clone(t)
		ev := w2.returned["fulfillment"].(map[string]any)["events"].([]any)
		w2.returned["fulfillment"].(map[string]any)["events"] = append(ev, copyJSON(t, ev[0]))
		r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELRecordEntry, rec)
		assert.Equal(t, adapter.Fail, r.Status)
		assert.Contains(t, r.Detail, "more than one")
	})
}

func TestExtensionRound2Cases(t *testing.T) {
	w := newWorld(t)
	const rec = "fulfillment_event/evt_2"
	profileCfg := func(w *elWorld) map[string]any {
		return w.profile["ucp"].(map[string]any)["capabilities"].(map[string]any)[ExtensionMember].([]any)[0].(map[string]any)["config"].(map[string]any)
	}

	t.Run("the chain needs every record resolved and citing the deal", func(t *testing.T) {
		w2 := w.clone(t)
		delete(w2.capsules, "https://shop.example/records/deal-7f3a1c-adj_1.json")
		r := rowOf(t, checkBody(t, w2.returned, w2.policy(t, true)), PropELChain, "")
		assert.Equal(t, adapter.NotChecked, r.Status)
		assert.Contains(t, r.Detail, "1 of 2 records")
	})

	t.Run("webhook attribution needs the key set bound to the UCP-Agent origin by the policy", func(t *testing.T) {
		p := w.policy(t, true)
		delete(p.Pins, PinKeysOrigin)
		rs := elRows(Adapter{}.Check(webhookBytes(t, "06-webhook-returned.json"), p))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELProfile, ""))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELAttribution, rec))
		p.Pins[PinKeysOrigin] = "https://other.example"
		rs = elRows(Adapter{}.Check(webhookBytes(t, "06-webhook-returned.json"), p))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELProfile, ""))
	})

	t.Run("a card-only member on a checkout response is not a request", func(t *testing.T) {
		w2 := w.clone(t)
		m := w2.held[ExtensionMember].(map[string]any)
		delete(m, "deal_id")
		delete(m, "terms")
		rs := checkBody(t, w2.held, w2.policy(t, true))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELMember, ""))
	})

	t.Run("members the schema does not allow are refused", func(t *testing.T) {
		for name, mut := range map[string]func(w *elWorld){
			"card_forms entry not a string": func(w *elWorld) { profileCfg(w)["card_forms"] = []any{"standard_history/5", 42} },
			"config member":                 func(w *elWorld) { profileCfg(w)["extra"] = true },
			"sealed_terms extra":            func(w *elWorld) { profileCfg(w)["sealed_terms"].(map[string]any)["x"] = 1 },
		} {
			w2 := w.clone(t)
			mut(w2)
			assert.Equal(t, adapter.Fail, status(t, checkBody(t, w2.presented, w2.policy(t, true)), PropELProfile, ""), name)
		}
		for name, mut := range map[string]func(w *elWorld){
			"buyer_card extra": func(w *elWorld) {
				w.presented[ExtensionMember].(map[string]any)["buyer_card"].(map[string]any)["x"] = 1
			},
			"terms extra":  func(w *elWorld) { w.presented[ExtensionMember].(map[string]any)["terms"].(map[string]any)["x"] = 1 },
			"member extra": func(w *elWorld) { w.presented[ExtensionMember].(map[string]any)["x"] = 1 },
		} {
			w2 := w.clone(t)
			mut(w2)
			assert.Equal(t, adapter.Fail, status(t, checkBody(t, w2.presented, w2.policy(t, true)), PropELMember, ""), name)
		}
		w3 := w.clone(t)
		w3.returned[ExtensionMember].(map[string]any)["records"].([]any)[0].(map[string]any)["record"].(map[string]any)["document_uri"] = "https://shop.example/x"
		assert.Equal(t, adapter.Fail, status(t, checkBody(t, w3.returned, w3.policy(t, true)), PropELMember, ""))
	})
}

func TestExtensionRound3Cases(t *testing.T) {
	w := newWorld(t)

	t.Run("a malformed record reference keeps the chain from passing", func(t *testing.T) {
		w2 := w.clone(t)
		recs := w2.returned[ExtensionMember].(map[string]any)["records"].([]any)
		recs[1].(map[string]any)["record"].(map[string]any)["digest"] = "XYZ"
		rs := checkBody(t, w2.returned, w2.policy(t, true))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELMember, ""))
		assert.Equal(t, adapter.NotChecked, status(t, rs, PropELChain, ""))
	})

	t.Run("a checkout in an HTTP response is never a request half", func(t *testing.T) {
		w2 := w.clone(t)
		co := w2.held
		delete(co, "status")
		m := co[ExtensionMember].(map[string]any)
		delete(m, "deal_id")
		delete(m, "terms")
		body, err := json.Marshal(co)
		require.NoError(t, err)
		raw := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + string(body)
		rs := elRows(Adapter{}.Check([]byte(raw), w2.policy(t, true)))
		assert.Equal(t, adapter.Fail, status(t, rs, PropELMember, ""))
	})

	t.Run("an empty member name is an unexpected member", func(t *testing.T) {
		k, bad := extraKey(map[string]any{"": 1, "a": 2}, "a")
		assert.True(t, bad)
		assert.Empty(t, k)
		w2 := w.clone(t)
		w2.presented[ExtensionMember].(map[string]any)[""] = 1
		assert.Equal(t, adapter.Fail, status(t, checkBody(t, w2.presented, w2.policy(t, true)), PropELMember, ""))
	})

	t.Run("a numeric digest is not a hex digest", func(t *testing.T) {
		assert.False(t, isHex64(json.Number(strings.Repeat("1", 64))))
		assert.True(t, isHex64(strings.Repeat("a", 64)))
	})
}
