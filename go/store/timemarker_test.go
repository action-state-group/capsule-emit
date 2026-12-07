// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/action-state-group/agent-action-capsule/go/canonical"
	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// legacyRecordID is the record of testdata/time-marker/legacy-record.json.
const legacyRecordID = "a329e29bf10f8c8cb5939a689f8b4b1eb901670d27417edbd1c0a73d5473a646"

const timeMarkerSentinel = "SENTINEL-STATEMENT-DO-NOT-DISCLOSE"

func sentinelEntry(entry Entry) Entry {
	entry.Statement = json.RawMessage(`{"note":"` + timeMarkerSentinel + `"}`)
	return entry
}

// withheldBundle is the bundle of record id with every header withheld.
func withheldBundle(t *testing.T, book *Book, id string) []byte {
	t.Helper()
	bundle, err := book.Bundle(context.Background(), BundleRequest{Root: id, Suppress: []string{HeaderMember}})
	require.NoError(t, err)
	assert.NotContains(t, string(bundle.JSON), timeMarkerSentinel, "a withheld bundle discloses no statement")
	return bundle.JSON
}

// capsuleMember is the raw member of a record's stored capsule.
func capsuleMember(t *testing.T, book *Book, id string) (string, bool) {
	t.Helper()
	stored, err := book.storedLocked(context.Background(), id)
	require.NoError(t, err)
	decoded, err := decodeJSON(stored.Capsule)
	require.NoError(t, err)
	member, ok := decoded.(map[string]any)[TimeMarkerMember]
	if !ok {
		return "", false
	}
	raw, err := canonicalJSON(member)
	require.NoError(t, err)
	return string(raw), true
}

// peerOf is the record id's entry of a verified bundle.
func peerOf(t *testing.T, data []byte, id string) PeerRecord {
	t.Helper()
	verified, err := VerifyBundle(data)
	require.NoError(t, err)
	for _, r := range verified.Records {
		if r.RecordID == id {
			return r
		}
	}
	require.FailNow(t, "record not in the bundle", id)
	return PeerRecord{}
}

type timeMarkerCase struct {
	name   string
	root   string
	bundle []byte
	member string // the capsule member, "" when absent
	marker TimeMarker
}

// timeMarkerCases builds one withheld bundle of each case.
func timeMarkerCases(t *testing.T) []timeMarkerCase {
	t.Helper()
	ctx := context.Background()
	var cases []timeMarkerCase
	add := func(name string, book *Book, id, member string, marker TimeMarker) {
		got, has := capsuleMember(t, book, id)
		require.Equal(t, member != "", has, name)
		assert.Equal(t, member, got, name)
		data := withheldBundle(t, book, id)
		peer := peerOf(t, data, id)
		assert.Nil(t, peer.Header, name+": the header is withheld")
		assert.Equal(t, marker, peer.TimeMarker, name)
		cases = append(cases, timeMarkerCase{name: name, root: id, bundle: data, member: member, marker: marker})
	}

	// A placed case book: a placed record, an unmarked live record after it,
	// and a Close over the placed records.
	f := newFixture(t, "placed", 7)
	placed := placedBook(t, f)
	one := mustAppend(t, placed, sentinelEntry(placedEntry("one", placedDay)))
	mustAppend(t, placed, placedEntry("two", placedDay))
	period := ClosePeriod{Start: time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)}
	closed, err := placed.Close(ctx, CloseInput{Reconcile: ReconcileInput{Compare: SamePayloadCommitments}, Counterparty: "party-b", Period: period})
	require.NoError(t, err)
	live := mustAppend(t, placed, sentinelEntry(observation("s", "live")))
	add("placed-record", placed, one.RecordID, `{"placement":"stated","rule":1}`, TimeMarker{Known: true, Placed: true})
	add("placed-close", placed, closed.RecordID, `{"placed_records":2,"rule":1}`, TimeMarker{Known: true, PlacedRecords: 2})
	add("new-unmarked", placed, live.RecordID, `{"rule":1}`, TimeMarker{Known: true})

	// A reproduced book.
	g := newFixture(t, "repro", 3)
	cfg := g.config(t)
	at := time.Date(2026, 10, 31, 0, 0, 0, 0, time.UTC)
	cfg.Now, cfg.Reproduction = func() time.Time { return at }, true
	repro, err := Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = repro.Release() })
	r := mustAppend(t, repro, sentinelEntry(observation("s", "one")))
	add("reproduced-record", repro, r.RecordID, `{"reproduction":"caller","rule":1}`, TimeMarker{Known: true, Reproduced: true})

	// A plain live book states the rule on every record it seals, marked or
	// not (evidencebook#1336): a record of it is provably unmarked.
	h := newFixture(t, "plain-live", 4)
	plain := h.open(t)
	plainRecord := mustAppend(t, plain, sentinelEntry(observation("s", "one")))
	add("plain-live-record", plain, plainRecord.RecordID, `{"rule":1}`, TimeMarker{Known: true})

	// A record sealed before the rule (a plain live book's before this
	// change, or PR 1335's): its bundle was written then and is kept as it
	// was, since the book cannot write it any more. No member, so unknown.
	legacy, err := os.ReadFile(filepath.Join("testdata", "time-marker", "legacy-record.json"))
	require.NoError(t, err)
	assert.NotContains(t, string(legacy), timeMarkerSentinel)
	assert.Nil(t, peerOf(t, legacy, legacyRecordID).Header, "legacy-record: the header is withheld")
	assert.Equal(t, TimeMarker{}, peerOf(t, legacy, legacyRecordID).TimeMarker)
	cases = append(cases, timeMarkerCase{name: "legacy-record", root: legacyRecordID, bundle: legacy})
	return cases
}

func TestTimeMarkerOfEachCaseIsInItsWithheldBundle(t *testing.T) {
	cases := timeMarkerCases(t)
	require.Len(t, cases, 6)
	for _, c := range cases {
		// The member is in the capsule the bundle carries, not in the header.
		var wire struct {
			Records []json.RawMessage `json:"records"`
		}
		require.NoError(t, json.Unmarshal(c.bundle, &wire), c.name)
		found := false
		for _, raw := range wire.Records {
			var capsule map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(raw, &capsule))
			var id string
			require.NoError(t, json.Unmarshal(capsule["capsule_id"], &id))
			if id != c.root {
				continue
			}
			found = true
			member, has := capsule[TimeMarkerMember]
			assert.Equal(t, c.member != "", has, c.name)
			if has {
				assert.JSONEq(t, c.member, string(member), c.name)
			}
		}
		assert.True(t, found, c.name)
	}
}

// An old withheld bundle (no member) proves nothing: it is not Known, so it
// is neither marked nor provably unmarked, while a new unmarked record is
// provably unmarked.
func TestAnAbsentTimeMarkerNeverProvesAnUnmarkedRecord(t *testing.T) {
	cases := timeMarkerCases(t)
	byName := map[string]timeMarkerCase{}
	for _, c := range cases {
		byName[c.name] = c
	}
	assert.False(t, byName["legacy-record"].marker.Known)
	assert.True(t, byName["new-unmarked"].marker.Known)
	assert.Equal(t, TimeMarker{Known: true}, byName["new-unmarked"].marker, "provably unmarked: known, with no marker")
}

func TestTimeMarkerSurvivesAReopenWithoutPlacementPermission(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "placed", 7)
	book := placedBook(t, f)
	mustAppend(t, book, sentinelEntry(placedEntry("one", placedDay)))
	require.NoError(t, book.Release())
	// Reopened to continue: placement is no longer allowed, but the Close
	// still counts the placed record, and its capsule says so.
	reopened := f.open(t)
	period := ClosePeriod{Start: time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)}
	closed, err := reopened.Close(ctx, CloseInput{Reconcile: ReconcileInput{Compare: SamePayloadCommitments}, Counterparty: "party-b", Period: period})
	require.NoError(t, err)
	require.Equal(t, 1, closed.Header.PlacedRecords)
	member, has := capsuleMember(t, reopened, closed.RecordID)
	require.True(t, has)
	assert.Equal(t, `{"placed_records":1,"rule":1}`, member)
	peer := peerOf(t, withheldBundle(t, reopened, closed.RecordID), closed.RecordID)
	assert.Equal(t, TimeMarker{Known: true, PlacedRecords: 1}, peer.TimeMarker)
}

func TestTheSealerAloneSetsTheTimeMarker(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "placed", 7)
	book := placedBook(t, f)

	entry := placedEntry("one", placedDay)
	entry.Members = map[string]json.RawMessage{TimeMarkerMember: json.RawMessage(`{"rule":1}`)}
	_, err := book.Append(ctx, entry)
	assert.ErrorIs(t, err, ErrInvalid, "a caller's member of the name is refused")
	assert.Zero(t, book.Size())

	capsuleEntry := func() Entry {
		return Entry{RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: "s", PlacedAt: placedDay}
	}
	// A caller-sealed capsule carries the book's value, exactly.
	var sealWith func(value json.RawMessage) CapsuleSealer
	identity, err := emit.NewEd25519SigningIdentity(seededKey(7))
	require.NoError(t, err)
	sealWith = func(value json.RawMessage) CapsuleSealer {
		return func(_ Header, header []byte) (emit.Result, error) {
			extensions := []emit.Extension{{Name: RecordHeaderMember, Value: header}}
			if value != nil {
				extensions = append(extensions, emit.Extension{Name: TimeMarkerMember, Value: value})
			}
			return emit.Seal(emit.SealInput{Capsule: emit.Input{
				ActionID: "x#1", ActionType: emit.ActionTypeFYI, Operator: "placed-operator", Developer: "evidencebook",
				Timestamp: placedDay, Extensions: extensions,
			}, Identity: identity, Payload: json.RawMessage(`{"a":1}`)})
		}
	}
	for name, value := range map[string]json.RawMessage{
		"missing": nil, "another value": json.RawMessage(`{"rule":1}`), "more than the header": json.RawMessage(`{"placed_records":1,"placement":"stated","rule":1}`),
	} {
		_, err = book.AppendCapsule(ctx, capsuleEntry(), nil, sealWith(value))
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
	assert.Zero(t, book.Size(), "a refused capsule writes nothing")

	entry = capsuleEntry()
	var want json.RawMessage
	sealer := func(h Header, header []byte) (emit.Result, error) {
		var err error
		if want, err = book.TimeMarkerFor(h); err != nil {
			return emit.Result{}, err
		}
		return sealWith(want)(h, header)
	}
	record, err := book.AppendCapsule(ctx, entry, nil, sealer)
	require.NoError(t, err)
	member, has := capsuleMember(t, book, record.RecordID)
	require.True(t, has)
	assert.Equal(t, `{"placement":"stated","rule":1}`, member)
}

func TestATimeMarkerThatDisagreesWithItsHeaderIsRefused(t *testing.T) {
	// A plain book's unmarked header, in a capsule sealed with a member
	// claiming a placement: capsule_id and signature are valid, the member is
	// not. The book's own sealer always writes the right member, so the
	// capsule is sealed here the way a foreign producer could.
	f := newFixture(t, "plain", 8)
	book := f.open(t)
	at := time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)
	header := Header{Version: HeaderVersion, BookID: "plain", Seq: 1, RecordType: "observation", EpistemicType: ObservedEvent, CommittedAt: at.Format(time.RFC3339Nano), Links: []Link{}, SubjectRef: "s"}
	headerBytes, err := canonicalJSON(header)
	require.NoError(t, err)
	identity, err := signingIdentity(context.Background(), book.signer)
	require.NoError(t, err)
	sealed, err := emit.Seal(emit.SealInput{
		Capsule: emit.Input{
			ActionID: recordLocator(book.id, 1), ActionType: emit.ActionTypeFYI, Operator: book.operator, Developer: book.developer, Timestamp: at,
			Extensions: capsuleMembers(map[string]json.RawMessage{TimeMarkerMember: json.RawMessage(`{"placement":"stated","rule":1}`)}),
		},
		Payload:  json.RawMessage(headerBytes),
		Identity: identity,
	})
	require.NoError(t, err)
	err = checkCapsuleCommitsHeader(sealed.CapsuleID, sealed.Payload, headerBytes)
	assert.ErrorIs(t, err, ErrCorrupt)
	assert.Contains(t, err.Error(), TimeMarkerMember)
}

func TestAnAlteredTimeMarkerFailsTheBundle(t *testing.T) {
	cases := timeMarkerCases(t)
	var placed timeMarkerCase
	for _, c := range cases {
		if c.name == "placed-record" {
			placed = c
		}
	}
	for name, edit := range map[string]func([]byte) []byte{
		"removed": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"evidence_time_marker":{"placement":"stated","rule":1},`), nil, 1)
		},
		"altered": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"placement":"stated"`), []byte(`"placement":"statem"`), 1)
		},
	} {
		edited := edit(placed.bundle)
		require.NotEqual(t, string(placed.bundle), string(edited), name+": the edit found the member")
		_, err := VerifyBundle(edited)
		assert.Error(t, err, name)
	}
}

func TestTimeMarkerShapes(t *testing.T) {
	good := map[string]TimeMarker{
		`{"rule":1}`:                                            {Known: true},
		`{"rule":1,"placement":"stated"}`:                       {Known: true, Placed: true},
		`{"rule":1,"placed_records":3}`:                         {Known: true, PlacedRecords: 3},
		`{"rule":1,"reproduction":"caller"}`:                    {Known: true, Reproduced: true},
		`{"rule":1,"reproduction":"caller","placed_records":2}`: {Known: true, Reproduced: true, PlacedRecords: 2},
	}
	for text, want := range good {
		decoded, err := decodeJSON([]byte(text))
		require.NoError(t, err)
		got, err := parseTimeMarker(decoded)
		require.NoError(t, err, text)
		assert.Equal(t, want, got, text)
	}
	for _, text := range []string{
		`[]`, `null`, `{}`, `{"rule":2}`, `{"rule":"1"}`, `{"rule":1.0}`, `{"rule":1,"extra":true}`,
		`{"rule":1,"placement":"actual"}`, `{"rule":1,"reproduction":"clock"}`, `{"rule":1,"placed_records":0}`,
		`{"rule":1,"placed_records":-1}`, `{"rule":1,"placed_records":"2"}`, `{"rule":1,"placement":null}`,
		`{"rule":1,"placement":"stated","reproduction":"caller"}`, `{"rule":1,"placement":"stated","placed_records":1}`,
	} {
		decoded, err := decodeJSON([]byte(text))
		require.NoError(t, err)
		_, err = parseTimeMarker(decoded)
		assert.ErrorIs(t, err, ErrInvalid, text)
	}
}

// The withheld bundles of each case are kept for the capsule-cli refusal:
// testdata/time-marker/<case>.json. Regenerate for an intended change only
// (EB_WRITE_TIME_MARKER_VECTORS=1).
func TestTimeMarkerBundleFixtures(t *testing.T) {
	cases := timeMarkerCases(t)
	index := map[string]any{}
	dir := filepath.Join("testdata", "time-marker")
	for _, c := range cases {
		index[c.name] = map[string]any{"record_id": c.root, "member": json.RawMessage(orNull(c.member)), "known": c.marker.Known, "placed": c.marker.Placed, "placed_records": c.marker.PlacedRecords, "reproduced": c.marker.Reproduced}
	}
	indexBytes, err := json.MarshalIndent(index, "", "  ")
	require.NoError(t, err)
	indexBytes = append(indexBytes, '\n')
	if os.Getenv("EB_WRITE_TIME_MARKER_VECTORS") != "" {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		for _, c := range cases {
			require.NoError(t, os.WriteFile(filepath.Join(dir, c.name+".json"), c.bundle, 0o644))
		}
		require.NoError(t, os.WriteFile(filepath.Join(dir, "index.json"), indexBytes, 0o644))
	}
	want, err := os.ReadFile(filepath.Join(dir, "index.json"))
	require.NoError(t, err)
	assert.Equal(t, string(want), string(indexBytes))
	for _, c := range cases {
		data, err := os.ReadFile(filepath.Join(dir, c.name+".json"))
		require.NoError(t, err)
		// The fixture is a bundle every verifier here reads the same way.
		assert.Equal(t, c.marker, peerOf(t, data, c.root).TimeMarker, c.name)
		assert.Equal(t, string(c.bundle), string(data), c.name+": regenerate with EB_WRITE_TIME_MARKER_VECTORS=1 for an intended change")
	}
}

func orNull(member string) string {
	if member == "" {
		return "null"
	}
	return member
}

// A caller-sealed record carries its header inside its Capsule, so a bundle
// shows the header and capsule_id vouches for it with no certificate or
// checkpoint. With a valid capsule_id throughout, the public verifier refuses a
// member that disagrees with that header, and takes the member the sealer wrote.
func TestVerifyBundleRefusesAMemberThatDisagreesWithAShownHeader(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "placed", 7)
	book := placedBook(t, f)
	identity, err := emit.NewEd25519SigningIdentity(seededKey(7))
	require.NoError(t, err)
	sealer := func(h Header, header []byte) (emit.Result, error) {
		marker, err := book.TimeMarkerFor(h)
		if err != nil {
			return emit.Result{}, err
		}
		return emit.Seal(emit.SealInput{Capsule: emit.Input{
			ActionID: "x#1", ActionType: emit.ActionTypeFYI, Operator: "placed-operator", Developer: "evidencebook",
			Timestamp: placedDay, Extensions: []emit.Extension{{Name: RecordHeaderMember, Value: header}, {Name: TimeMarkerMember, Value: marker}},
		}, Identity: identity, Payload: json.RawMessage(`{"a":1}`)})
	}
	record, err := book.AppendCapsule(ctx, Entry{RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: "s", PlacedAt: placedDay}, nil, sealer)
	require.NoError(t, err)
	bundle, err := book.Bundle(ctx, BundleRequest{Root: record.RecordID})
	require.NoError(t, err)

	// withMember re-ids the bundle's placed capsule with member (nil removes it).
	withMember := func(member any) []byte {
		decoded, err := decodeJSON(bundle.JSON)
		require.NoError(t, err)
		tree := decoded.(map[string]any)
		delete(tree, "completeness_certificate")
		delete(tree, "checkpoint")
		var capsule map[string]any
		for _, r := range tree["records"].([]any) {
			if c := r.(map[string]any); c["capsule_id"] == record.RecordID {
				capsule = c
			}
		}
		require.NotNil(t, capsule)
		delete(capsule, "capsule_id")
		if member == nil {
			delete(capsule, TimeMarkerMember)
		} else {
			capsule[TimeMarkerMember] = member
		}
		newID, err := canonical.ComputeCapsuleID(capsule)
		require.NoError(t, err)
		capsule["capsule_id"] = newID
		tree["root"] = newID
		out, err := json.Marshal(tree)
		require.NoError(t, err)
		return out
	}
	peer := func(v VerifiedBundle) PeerRecord {
		for _, r := range v.Records {
			if r.Header != nil && r.Header.Placement != nil {
				return r
			}
		}
		require.FailNow(t, "no placed record with a verified header")
		return PeerRecord{}
	}
	one := json.Number("1")

	good, err := VerifyBundle(withMember(map[string]any{"rule": one, "placement": "stated"}))
	require.NoError(t, err)
	assert.True(t, peer(good).HeaderVerified)
	assert.Equal(t, TimeMarker{Known: true, Placed: true}, peer(good).TimeMarker)

	// A member that says nothing about the placement the header shows, and one
	// that claims a reproduction it does not carry.
	_, err = VerifyBundle(withMember(map[string]any{"rule": one}))
	assert.ErrorIs(t, err, ErrInvalid)
	assert.Contains(t, err.Error(), "disagrees")
	_, err = VerifyBundle(withMember(map[string]any{"rule": one, "placement": "stated", "reproduction": "caller"}))
	assert.ErrorIs(t, err, ErrInvalid)

	// No member: a legacy record, readable, and not known.
	legacy, err := VerifyBundle(withMember(nil))
	require.NoError(t, err)
	assert.Equal(t, TimeMarker{}, peer(legacy).TimeMarker)
}

func TestAPlacedRecordsCountPastTwoToTheThirtyOneIsACount(t *testing.T) {
	decoded, err := decodeJSON([]byte(`{"rule":1,"placed_records":3000000000}`))
	require.NoError(t, err)
	marker, err := parseTimeMarker(decoded)
	if math.MaxInt <= math.MaxInt32 {
		assert.ErrorIs(t, err, ErrInvalid, "not a count this platform's int holds")
		return
	}
	require.NoError(t, err)
	assert.Equal(t, int64(3_000_000_000), int64(marker.PlacedRecords))
}

// A plain live book states the rule on every record it seals, a Close
// included (evidencebook#1336).
func TestAPlainLiveBookSealsTheRuleOnEveryRecord(t *testing.T) {
	ctx := context.Background()
	book := newFixture(t, "plain", 8).open(t)
	live := mustAppend(t, book, observation("s", "one"))
	closed, err := book.Close(ctx, CloseInput{Reconcile: ReconcileInput{Compare: SamePayloadCommitments}, Counterparty: "party-b", Period: ClosePeriod{Start: time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)}})
	require.NoError(t, err)
	for _, id := range []string{live.RecordID, closed.RecordID} {
		member, has := capsuleMember(t, book, id)
		require.True(t, has, id)
		assert.Equal(t, `{"rule":1}`, member)
		assert.Equal(t, TimeMarker{Known: true}, peerOf(t, withheldBundle(t, book, id), id).TimeMarker, "provably unmarked")
	}
}

// The cutover is the sealer's, not AppendCapsule's: a caller-sealed record of
// a plain book states nothing and the book still takes it (the deal caller),
// and a member it adds that the book's rule does not call for is refused.
func TestACallerSealedRecordOfAPlainBookNeedsNoMarker(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "plain", 8)
	book := f.open(t)
	identity, err := emit.NewEd25519SigningIdentity(seededKey(8))
	require.NoError(t, err)
	sealWith := func(value json.RawMessage) CapsuleSealer {
		return func(_ Header, header []byte) (emit.Result, error) {
			extensions := []emit.Extension{{Name: RecordHeaderMember, Value: header}}
			if value != nil {
				extensions = append(extensions, emit.Extension{Name: TimeMarkerMember, Value: value})
			}
			return emit.Seal(emit.SealInput{Capsule: emit.Input{
				ActionID: "x#1", ActionType: emit.ActionTypeFYI, Operator: "plain-operator", Developer: "evidencebook",
				Timestamp: time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC), Extensions: extensions,
			}, Identity: identity, Payload: json.RawMessage(`{"a":1}`)})
		}
	}
	entry := Entry{RecordType: "observation", EpistemicType: ObservedEvent, SubjectRef: "s"}
	_, err = book.AppendCapsule(ctx, entry, nil, sealWith(json.RawMessage(`{"rule":1}`)))
	assert.ErrorIs(t, err, ErrInvalid)
	assert.Zero(t, book.Size())
	record, err := book.AppendCapsule(ctx, entry, nil, sealWith(nil))
	require.NoError(t, err)
	_, has := capsuleMember(t, book, record.RecordID)
	assert.False(t, has, "caller-sealed under the unchanged rule: no member, so unknown")
	stored, err := book.storedLocked(ctx, record.RecordID)
	require.NoError(t, err)
	marker, err := ReadTimeMarker(stored.Capsule)
	require.NoError(t, err)
	assert.Equal(t, TimeMarker{}, marker)
}
