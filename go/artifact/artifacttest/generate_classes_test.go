package artifacttest

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"testing"

	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/artifact"
	"github.com/stretchr/testify/require"
)

// The record class vectors (docs/artifact-store.md, "Record classes"). The generator
// builds these records, their checksums and their lines itself, so the vectors
// check the stores against an independent encoding.

// classRecord is a record with a class, in its JSONL member order.
type classRecord struct {
	CapsuleID        string              `json:"capsule_id"`
	Class            string              `json:"class,omitempty"`
	Capsule          []byte              `json:"capsule"`
	ProducerEnvelope []byte              `json:"producer_envelope"`
	Artifacts        []artifact.Artifact `json:"artifacts"`
}

// ClassChoiceVector pins which class a writer picks from what it holds.
// Envelope and content validity are recorded separately: a verified envelope
// over invalid content and a failing envelope are different branches.
type ClassChoiceVector struct {
	Name      string `json:"name"`
	Writer    string `json:"writer"`
	CapsuleID string `json:"capsule_id"`
	Body      []byte `json:"body"`
	Signature string `json:"signature,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	// Envelope: absent, undecodable, failed or verified.
	Envelope string `json:"envelope"`
	// Content: capsule (format 4, Class 1, computed id), padding or invalid.
	Content string `json:"content"`
	// Expect: a class, or refused.
	Expect string `json:"expect"`
	Warn   bool   `json:"warn,omitzero"`
}

// vectorsFile is Vectors as written: class records sit beside the others, and
// the class choice section follows.
type vectorsFile struct {
	Format      string              `json:"format"`
	Contract    string              `json:"contract"`
	Keys        map[string]string   `json:"keys"`
	Records     map[string]any      `json:"records"`
	Checksums   []ChecksumVector    `json:"checksums"`
	Lines       []LineVector        `json:"lines"`
	IndexRows   []IndexRowVector    `json:"index_rows"`
	Open        []OpenVector        `json:"open"`
	Cases       []Case              `json:"cases"`
	ClassChoice []ClassChoiceVector `json:"class_choice"`
}

// classChecksum is the contract's storage checksum, with "class" after
// "capsule_id" when the record has one.
func classChecksum(t *testing.T, r classRecord) string {
	type item struct {
		Name          string `json:"name"`
		Binding       string `json:"binding,omitempty"`
		State         string `json:"state"`
		ContentSHA256 string `json:"content_sha256,omitempty"`
	}
	items := []item{}
	for _, a := range r.Artifacts {
		state := a.State
		if state == artifact.Purged {
			state = artifact.Present
		}
		items = append(items, item{a.Name, string(a.Binding), string(state), a.ContentSHA256})
	}
	slices.SortFunc(items, func(a, b item) int { return strings.Compare(a.Name, b.Name) })
	data, err := json.Marshal(struct {
		CapsuleID        string `json:"capsule_id"`
		Class            string `json:"class,omitempty"`
		Capsule          string `json:"capsule"`
		ProducerEnvelope string `json:"producer_envelope"`
		Artifacts        []item `json:"artifacts"`
	}{r.CapsuleID, r.Class, base64.StdEncoding.EncodeToString(r.Capsule),
		base64.StdEncoding.EncodeToString(r.ProducerEnvelope), items})
	require.NoError(t, err)
	return digestOf(string(data))
}

// rewrite changes members of a sealed Capsule and recomputes its capsule_id.
func rewrite(t *testing.T, capsule []byte, members map[string]any) (string, []byte) {
	var body map[string]any
	require.NoError(t, jsonv2.Unmarshal(capsule, &body))
	for name, value := range members {
		body[name] = value
	}
	delete(body, "capsule_id")
	id, err := emit.DigestJSON(body)
	require.NoError(t, err)
	body["capsule_id"] = id
	data, err := jsonv2.Marshal(body, jsonv2.Deterministic(true))
	require.NoError(t, err)
	return id, data
}

const (
	unsignedCapsule = "unsigned_capsule"
	entryClass      = "entry"
)

func (g *generator) recordClasses(v Vectors) vectorsFile {
	t := g.t
	out := vectorsFile{Format: v.Format, Contract: v.Contract, Keys: v.Keys, Records: map[string]any{},
		Checksums: v.Checksums, Lines: v.Lines, IndexRows: v.IndexRows, Open: v.Open, Cases: v.Cases}
	for name, r := range v.Records {
		out.Records[name] = r
		// The generator's checksum matches the store's for the default class.
		sum, err := r.StorageChecksum()
		require.NoError(t, err)
		require.Equal(t, sum, classChecksum(t, classRecord{r.CapsuleID, "", r.Capsule, r.ProducerEnvelope, r.Artifacts}), name)
	}
	classes := map[string]classRecord{}
	add := func(name, class, id string, capsule, envelope []byte, artifacts ...artifact.Artifact) classRecord {
		r := classRecord{id, class, capsule, append([]byte{}, envelope...), append([]artifact.Artifact{}, artifacts...)}
		classes[name] = r
		out.Records[name] = r
		return r
	}

	// Entries: opaque bytes under an id the caller names.
	opaque := []byte{0xff, 0xfe, '{', 0x00, '"', 'n', 'o', 't', ' ', 'j', 's', 'o', 'n'}
	entryID := digestOf("conformance entry")
	add("class.entry", entryClass, entryID, opaque, nil)
	add("class.entry.other", entryClass, entryID, []byte("another line"), nil)
	shaped := []byte(`{"operator":"op-a","developer":"dev-1","timestamp":"2026-10-15T00:00:00Z","fixture":{"tags":["red"],"level":"one"}}`)
	add("class.entry.json", entryClass, digestOf("conformance entry json"), shaped, nil)
	add("class.entry.with_envelope", entryClass, entryID, opaque, v.Records["empty"].ProducerEnvelope)
	add("class.entry.with_artifact", entryClass, entryID, opaque, nil,
		artifact.Artifact{Name: "note", Content: content("x"), State: artifact.Present})

	// Unsigned Capsules: the Capsule checks without an envelope.
	payload := `{"question":"unsigned?"}`
	sealed := g.seal("trusted", emit.Input{ActionID: "conformance-unsigned", ActionType: emit.ActionTypeFYI},
		json.RawMessage(payload), nil)
	original := artifact.Artifact{Name: "payload", Binding: artifact.PayloadDigest, Content: content(payload), State: artifact.Present}
	add("class.unsigned", unsignedCapsule, sealed.CapsuleID, sealed.Payload, nil, original)
	stored := original
	stored.ContentSHA256 = digestOf(payload)
	add("class.unsigned.stored", unsignedCapsule, sealed.CapsuleID, sealed.Payload, nil, stored)
	purged := stored
	purged.Content, purged.State = nil, artifact.Purged
	add("class.unsigned.purged", unsignedCapsule, sealed.CapsuleID, sealed.Payload, nil, purged)
	add("class.unsigned.with_envelope", unsignedCapsule, sealed.CapsuleID, sealed.Payload, sealed.Envelope)
	empty := v.Records["empty"]
	add("class.unsigned.of_empty", unsignedCapsule, empty.CapsuleID, empty.Capsule, nil)
	add("class.unsigned.wrong_id", unsignedCapsule, empty.CapsuleID, sealed.Payload, nil)
	invalidID, invalid := rewrite(t, sealed.Payload, map[string]any{"action_type": "act"})
	add("class.unsigned.class1_invalid", unsignedCapsule, invalidID, invalid, nil)
	padding := v.Records["padding"]
	add("class.unsigned.padding", unsignedCapsule, padding.CapsuleID, padding.Capsule, nil)
	add("class.capsule.no_envelope", "", empty.CapsuleID, empty.Capsule, nil)
	add("class.unknown", "archived", empty.CapsuleID, empty.Capsule, empty.ProducerEnvelope)
	add("class.entry.under_empty", entryClass, empty.CapsuleID, opaque, nil)

	for _, name := range []string{"class.entry", "class.entry.json", "class.unsigned.stored", "class.unsigned.purged"} {
		out.Checksums = append(out.Checksums, ChecksumVector{Record: name, StorageChecksum: classChecksum(t, classes[name])})
		line, err := jsonv2.Marshal(classes[name])
		require.NoError(t, err)
		out.Lines = append(out.Lines, LineVector{Record: name, Line: string(line)})
	}
	out.Open = append(out.Open, classOpenVectors(v.Keys["trusted"])...)
	out.Cases = append(out.Cases, classCases(v, classes)...)
	out.ClassChoice = g.classChoice(v, invalidID, invalid)
	return out
}

func classOpenVectors(trusted string) []OpenVector {
	key, none := []string{trusted}, []string{}
	limit := func(n int64) Options { return Options{MaxRecordBytes: &n} }
	return []OpenVector{
		{Name: "any_signer_without_keys", Namespace: "a", Trusted: none, Expect: "ok", Options: Options{AnySigner: true}},
		{Name: "any_signer_with_keys", Namespace: "a", Trusted: key, Expect: "invalid", Options: Options{AnySigner: true}},
		{Name: "admit_both_classes", Namespace: "a", Trusted: key, Expect: "ok", Options: Options{Admit: []string{unsignedCapsule, entryClass}}},
		{Name: "admit_unknown_class", Namespace: "a", Trusted: key, Expect: "invalid", Options: Options{Admit: []string{"archived"}}},
		{Name: "admit_default_class", Namespace: "a", Trusted: key, Expect: "invalid", Options: Options{Admit: []string{"capsule"}}},
		{Name: "max_record_bytes_ceiling", Namespace: "a", Trusted: key, Expect: "ok", Options: limit(256 << 20)},
		{Name: "max_record_bytes_above_ceiling", Namespace: "a", Trusted: key, Expect: "invalid", Options: limit(256<<20 + 1)},
		{Name: "max_record_bytes_zero", Namespace: "a", Trusted: key, Expect: "invalid", Options: limit(0)},
	}
}

func classCases(v Vectors, classes map[string]classRecord) []Case {
	both := []string{unsignedCapsule, entryClass}
	spec := func(o Options, trusted ...string) map[string]StoreSpec {
		if trusted == nil {
			trusted = []string{"trusted"}
		}
		return map[string]StoreSpec{"main": {Namespace: "conformance", Trusted: trusted, Options: o}}
	}
	admitting := spec(Options{Admit: both})
	limited := func(n int) map[string]StoreSpec {
		limit := int64(n)
		return spec(Options{Admit: both, MaxRecordBytes: &limit})
	}
	size := func(capsule, envelope []byte, artifacts []artifact.Artifact) int {
		n := len(capsule) + len(envelope)
		for _, a := range artifacts {
			n += len(a.Content)
		}
		return n
	}
	empty, basic, padding := v.Records["empty"], v.Records["basic"], v.Records["padding"]
	emptySize := size(empty.Capsule, empty.ProducerEnvelope, nil)
	basicSize := size(basic.Capsule, basic.ProducerEnvelope, basic.Artifacts)
	entry, shaped, unsigned := classes["class.entry"], classes["class.entry.json"], classes["class.unsigned"]
	reopen := func(admit ...string) Step {
		return Step{Op: "reopen", Admit: append([]string{}, admit...), Expect: "ok"}
	}
	listed := []string{"class.entry.json", "class.entry", "index.a"}
	indexed := func() []Step {
		return []Step{
			{Op: "find", Unordered: true, Expect: "ok", Found: listed},
			find(map[string]string{"operator": "op-a"}, "index.a"),
			find(map[string]string{"fixture.tags": "red"}, "index.a"),
			{Op: "find", Since: "2000-01-01T00:00:00Z", Expect: "ok", Found: []string{"index.a"}},
		}
	}
	putIndexed := []Step{put("class.entry.json", "ok"), put("class.entry", "ok"), put("index.a", "ok")}
	paths := []string{"operator", "fixture.tags"}
	c := func(name, description string, stores map[string]StoreSpec, steps []Step, requires ...string) Case {
		return Case{Name: name, Description: description, Requires: append([]string{"record_classes"}, requires...),
			Stores: stores, Steps: steps}
	}
	return []Case{
		c("class_entry_roundtrip", "An entry keeps its bytes exactly under the id the caller names, whatever they hold.", admitting,
			[]Step{put("class.entry", "ok"), get(entry.CapsuleID, "ok", "class.entry"), put("class.entry", "ok"),
				put("class.entry.other", "conflict"), put("class.entry.json", "ok"), get(shaped.CapsuleID, "ok", "class.entry.json"),
				purge(entry.CapsuleID, "ok"), get(entry.CapsuleID, "ok", "class.entry"), put("class.entry", "ok")}),
		c("class_unsigned_roundtrip", "An unsigned Capsule is checked as a Capsule, keeps originals and purges.", admitting,
			[]Step{put("class.unsigned", "ok"), get(unsigned.CapsuleID, "ok", "class.unsigned.stored"), put("class.unsigned", "ok"),
				purge(unsigned.CapsuleID, "ok"), get(unsigned.CapsuleID, "ok", "class.unsigned.purged"), put("class.unsigned", "purged")}),
		c("class_rejections", "A class does not relax its own checks, and a class is never inferred from content.", admitting,
			[]Step{put("class.entry.with_envelope", "invalid"), put("class.entry.with_artifact", "invalid"),
				put("class.unsigned.with_envelope", "invalid"), put("class.unsigned.wrong_id", "invalid"),
				put("class.unsigned.class1_invalid", "invalid"), put("class.unsigned.padding", "invalid"),
				put("class.capsule.no_envelope", "invalid"), put("class.unknown", "invalid"),
				put("empty.capsule_tampered", "invalid"), get(empty.CapsuleID, "not_found", ""), get(entry.CapsuleID, "not_found", "")}),
		c("class_not_admitted", "A store that admits no class reports unsupported and stores nothing.", spec(Options{}),
			[]Step{put("class.entry", "unsupported"), put("class.unsigned", "unsupported"),
				get(entry.CapsuleID, "not_found", ""), put("empty", "ok"), get(empty.CapsuleID, "ok", "empty.stored")}),
		c("class_not_admitted_on_read", "Reading a record of a class the store does not admit is unsupported; purge still erases.", admitting,
			[]Step{put("class.entry", "ok"), put("class.unsigned", "ok"), put("class.entry.under_empty", "ok"), reopen(),
				put("empty", "unsupported"),
				get(entry.CapsuleID, "unsupported", ""), get(unsigned.CapsuleID, "unsupported", ""),
				put("class.entry", "unsupported"), purge(unsigned.CapsuleID, "ok"), reopen(both...),
				get(entry.CapsuleID, "ok", "class.entry"), get(unsigned.CapsuleID, "ok", "class.unsigned.purged")}, "durable"),
		c("class_admit_is_per_class", "Admitting one class does not admit the other.", spec(Options{Admit: []string{entryClass}}),
			[]Step{put("class.unsigned", "unsupported"), put("class.entry", "ok")}),
		c("class_conflict_across_classes", "The same id under another class is a conflict.", admitting,
			[]Step{put("empty", "ok"), put("class.unsigned.of_empty", "conflict"), put("class.entry.under_empty", "conflict"),
				get(empty.CapsuleID, "ok", "empty.stored")}),
		c("any_signer", "With any_signer every signer is accepted, and the envelope is still verified.", spec(Options{AnySigner: true}, []string{}...),
			[]Step{put("untrusted", "ok"), put("padding.rotated", "ok"), put("empty.envelope_other_capsule", "invalid"),
				put("empty.broken_signature", "invalid"), put("class.capsule.no_envelope", "invalid"),
				put("empty.untrusted_envelope", "ok"), get(empty.CapsuleID, "ok", "empty.untrusted_envelope")}),
		c("size_limit_at", "A record exactly at max_record_bytes is admitted.", limited(emptySize),
			[]Step{put("empty", "ok"), get(empty.CapsuleID, "ok", "empty.stored")}),
		c("size_limit_over", "One byte over max_record_bytes is invalid.", limited(emptySize-1),
			[]Step{put("empty", "invalid"), get(empty.CapsuleID, "not_found", "")}),
		c("size_limit_on_read", "max_record_bytes limits admission, not reads.", limited(emptySize),
			[]Step{put("empty", "ok"), {Op: "reopen", MaxRecordBytes: new(int64(emptySize - 1)), Expect: "ok"},
				get(empty.CapsuleID, "ok", "empty.stored"), put("empty", "invalid")}, "durable"),
		c("size_limit_originals", "Originals count toward max_record_bytes.", limited(basicSize),
			[]Step{put("basic", "ok"), get(basic.CapsuleID, "ok", "basic.stored")}),
		c("size_limit_originals_over", "Originals one byte over max_record_bytes are invalid.", limited(basicSize-1),
			[]Step{put("basic", "invalid"), get(basic.CapsuleID, "not_found", "")}),
		c("size_limit_entry", "An entry exactly at max_record_bytes is admitted.", limited(len(entry.Capsule)),
			[]Step{put("class.entry", "ok"), get(entry.CapsuleID, "ok", "class.entry"), put("class.entry.json", "invalid"),
				put("padding", "invalid"), get(padding.CapsuleID, "not_found", "")}),
		c("size_limit_entry_over", "An entry one byte over max_record_bytes is invalid.", limited(len(entry.Capsule)-1),
			[]Step{put("class.entry", "invalid"), get(entry.CapsuleID, "not_found", "")}),
		c("class_index", "An entry is listed but never indexed by its content.", admitting,
			append(append([]Step{initIndex(paths...)}, putIndexed...),
				append(indexed(), append([]Step{{Op: "reindex", Paths: paths, Expect: "ok"}}, indexed()...)...)...), "index"),
		c("class_index_backfill", "A first index build lists entries without reading their content.", admitting,
			append(append(append([]Step{}, putIndexed...), initIndex(paths...)), indexed()...), "index"),
	}
}

func (g *generator) classChoice(v Vectors, invalidID string, invalid []byte) []ClassChoiceVector {
	t := g.t
	empty, padding := v.Records["empty"], v.Records["padding"]
	trusted := v.Keys["trusted"]
	verified := func(id string) string { return hex.EncodeToString(signID(t, id, g.keys["trusted"])) }
	broken := func(id string) string { return hex.EncodeToString(brokenSignature(signID(t, id, g.keys["trusted"]))) }
	raw := strings.Repeat("5a", 64) // a bare signature, not a COSE_Sign1
	var out []ClassChoiceVector
	add := func(name, writer, id string, body []byte, signature, keyID, envelope, content, expect string, warn bool) {
		out = append(out, ClassChoiceVector{name, writer, id, body, signature, keyID, envelope, content, expect, warn})
	}
	for _, writer := range []string{"disclosure", "stamp", "backfill"} {
		body := []byte(`{"kind":"` + writer + `"}`)
		add(writer+"_writer", writer, digestOf(writer), body, "", "", "absent", "invalid", entryClass, false)
	}
	add("custom_signature_valid_capsule", "capsule", empty.CapsuleID, empty.Capsule, raw, trusted, "undecodable", "capsule", entryClass, true)
	add("custom_signature_invalid_capsule", "capsule", invalidID, invalid, "not hex", trusted, "undecodable", "invalid", entryClass, true)
	add("key_id_without_signature", "capsule", empty.CapsuleID, empty.Capsule, "", trusted, "undecodable", "capsule", entryClass, true)
	add("failing_envelope_valid_capsule", "capsule", empty.CapsuleID, empty.Capsule, broken(empty.CapsuleID), trusted, "failed", "capsule", "refused", false)
	add("failing_envelope_invalid_capsule", "capsule", invalidID, invalid, broken(invalidID), trusted, "failed", "invalid", "refused", false)
	add("envelope_over_another_id", "capsule", empty.CapsuleID, empty.Capsule, verified(padding.CapsuleID), trusted, "failed", "capsule", "refused", false)
	add("key_id_not_the_signer", "capsule", empty.CapsuleID, empty.Capsule, verified(empty.CapsuleID), v.Keys["other"], "failed", "capsule", "refused", false)
	add("verified_valid_capsule", "capsule", empty.CapsuleID, empty.Capsule, verified(empty.CapsuleID), trusted, "verified", "capsule", "capsule", false)
	add("verified_padding", "capsule", padding.CapsuleID, padding.Capsule, verified(padding.CapsuleID), trusted, "verified", "padding", "capsule", false)
	add("verified_invalid_capsule", "capsule", invalidID, invalid, verified(invalidID), trusted, "verified", "invalid", entryClass, true)
	add("unsigned_valid_capsule", "capsule", empty.CapsuleID, empty.Capsule, "", "", "absent", "capsule", unsignedCapsule, false)
	add("unsigned_padding", "capsule", padding.CapsuleID, padding.Capsule, "", "", "absent", "padding", entryClass, true)
	add("unsigned_invalid_capsule", "capsule", invalidID, invalid, "", "", "absent", "invalid", entryClass, true)
	return out
}

// brokenSignature flips the last byte of an envelope's Ed25519 signature.
func brokenSignature(envelope []byte) []byte {
	broken := bytes.Clone(envelope)
	broken[len(broken)-1] ^= 1
	return broken
}
