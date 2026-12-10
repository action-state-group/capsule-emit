// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"path/filepath"
	"testing"
	"time"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
	aacwitness "github.com/action-state-group/agent-action-capsule/go/witness"
	emit "github.com/action-state-group/capsule-emit/go"
	"github.com/action-state-group/capsule-emit/go/artifact"
	artifactjsonl "github.com/action-state-group/capsule-emit/go/artifact/jsonl"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// legacySigner is a custodian written against the Signer interface alone.
type legacySigner struct{ Signer }

var _ Signer = legacySigner{}

func mldsa87Identity(t *testing.T, seed byte, cnsa bool) emit.SigningIdentity {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), append(make([]byte, 31), seed))
	require.NoError(t, err)
	identity, err := emit.NewMLDSA87SigningIdentity(key)
	require.NoError(t, err)
	if cnsa {
		identity, err = identity.WithCNSA2()
		require.NoError(t, err)
	}
	return identity
}

func trustingOriginals(t *testing.T, path, namespace string, signer Signer, opts ...artifact.Option) ArtifactStore {
	t.Helper()
	store, err := artifactjsonl.New(path, namespace, []ed25519.PublicKey{signer.PublicKey()}, opts...)
	require.NoError(t, err)
	require.NoError(t, store.Init(context.Background()))
	return SyncedFile(store, path)
}

// mldsaConfig is the fixture's book sealing its records with identity, its
// originals trusting both keys.
func mldsaConfig(t *testing.T, f *bookFixture, identity emit.SigningIdentity) Config {
	t.Helper()
	cfg := f.config(t)
	cfg.Signer = legacySigner{cfg.Signer}
	cfg.RecordIdentity = &identity
	cfg.Originals = trustingOriginals(t, filepath.Join(f.dir, "originals.jsonl"), "book", cfg.Signer, artifact.TrustMLDSA(identity.PublicKey()))
	return cfg
}

func openConfig(t *testing.T, cfg Config) *Book {
	t.Helper()
	book, err := Open(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = book.Release() })
	return book
}

// assertSealedBy checks the stored envelope verifies under identity's key and
// no other.
func assertSealedBy(t *testing.T, book *Book, recordID string, identity emit.SigningIdentity) {
	t.Helper()
	stored, err := book.store.GetRecord(context.Background(), recordID)
	require.NoError(t, err)
	verified, err := emit.VerifyEnvelopeWithKeys(recordID, stored.Envelope, identity.PublicKey())
	require.NoError(t, err)
	assert.Equal(t, identity.PublicKey(), []byte(verified.PublicKey))
	_, err = emit.VerifyEnvelopeWithKeys(recordID, stored.Envelope, mldsaIdentity(t, 99).PublicKey())
	assert.Error(t, err)
}

func callerSealer(t *testing.T, payload string, identity emit.SigningIdentity) CapsuleSealer {
	t.Helper()
	return func(header Header, headerJSON []byte) (emit.Result, error) {
		sealed, err := ownSealer(t, 1, payload, nil)(header, headerJSON)
		if err != nil {
			return emit.Result{}, err
		}
		sealed.Envelope, err = emit.Sign(emit.BuiltPayload{CapsuleID: sealed.CapsuleID, JSON: sealed.Payload}, identity)
		return sealed, err
	}
}

func TestABookSealsItsRecordsWithMLDSA(t *testing.T) {
	for name, identity := range map[string]emit.SigningIdentity{
		"ML-DSA-65":          mldsaIdentity(t, 1),
		"ML-DSA-87":          mldsa87Identity(t, 1, false),
		"ML-DSA-87 CNSA 2.0": mldsa87Identity(t, 1, true),
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newFixture(t, "book-a", 1)
			book := openConfig(t, mldsaConfig(t, f, identity))

			own := mustAppend(t, book, observation("s", `{"n":1}`))
			assertSealedBy(t, book, own.RecordID, identity)
			payload := `{"order":17}`
			sealed, err := book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload), callerSealer(t, payload, identity))
			require.NoError(t, err)
			assertSealedBy(t, book, sealed.RecordID, identity)
			held, err := book.originals.Get(ctx, sealed.RecordID)
			require.NoError(t, err)
			stored, err := book.store.GetRecord(ctx, sealed.RecordID)
			require.NoError(t, err)
			assert.Equal(t, stored.Envelope, held.ProducerEnvelope)

			size := book.Size()
			for who, other := range map[string]CapsuleSealer{
				"another ML-DSA key":        callerSealer(t, payload, mldsaIdentity(t, 2)),
				"the book's Ed25519 Signer": ownSealer(t, 1, payload, nil),
			} {
				_, err = book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload), other)
				assert.ErrorIs(t, err, ErrInvalid, who)
			}
			assert.Equal(t, size, book.Size())
		})
	}
}

func TestOriginalsThatOnlyResolveTheMLDSAKeyRefuseTheRecord(t *testing.T) {
	f := newFixture(t, "book-a", 1)
	identity := mldsaIdentity(t, 1)
	cfg := mldsaConfig(t, f, identity)
	cfg.Originals = trustingOriginals(t, filepath.Join(f.dir, "resolve.jsonl"), "book", cfg.Signer, artifact.ResolveKeys(identity.PublicKey()))
	book := openConfig(t, cfg)
	payload := `{"order":17}`
	_, err := book.AppendCapsule(context.Background(), publishedEntry(), boundPayload(payload), callerSealer(t, payload, identity))
	assert.ErrorIs(t, err, artifact.ErrUntrustedSigner)
	assert.Zero(t, book.Size())
}

func TestACNSAIdentityRefusesTheSameKeysSHA256Kid(t *testing.T) {
	cnsa := mldsa87Identity(t, 1, true)
	assert.Len(t, cnsa.KeyID(), 48)
	book := openConfig(t, mldsaConfig(t, newFixture(t, "book-a", 1), cnsa))
	payload := `{"order":17}`
	_, err := book.AppendCapsule(context.Background(), publishedEntry(), boundPayload(payload), callerSealer(t, payload, mldsa87Identity(t, 1, false)))
	assert.ErrorIs(t, err, ErrInvalid)
	assert.Zero(t, book.Size())
}

func TestARetriedCallerSealedRecordKeepsTheStoredEnvelope(t *testing.T) {
	ctx := context.Background()
	identity := mldsaIdentity(t, 1)
	cfg := mldsaConfig(t, newFixture(t, "book-a", 1), identity)
	cfg.Store = &failingStore{Store: cfg.Store, fail: true}
	book := openConfig(t, cfg)
	payload := `{"order":17}`
	_, err := book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload), callerSealer(t, payload, identity))
	require.Error(t, err)
	record, err := book.AppendCapsule(ctx, publishedEntry(), boundPayload(payload), callerSealer(t, payload, identity))
	require.NoError(t, err)
	held, err := book.originals.Get(ctx, record.RecordID)
	require.NoError(t, err)
	stored, err := book.store.GetRecord(ctx, record.RecordID)
	require.NoError(t, err)
	assert.Equal(t, held.ProducerEnvelope, stored.Envelope)
	assert.EqualValues(t, 1, book.Size())
}

func TestTurningMLDSAOffDoesNotExportItsRecords(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-a", 1)
	identity := mldsaIdentity(t, 1)
	on, err := Open(ctx, mldsaConfig(t, f, identity))
	require.NoError(t, err)
	record := mustAppend(t, on, observation("s", `{"n":1}`))
	_, err = on.CloseForWindows(ctx, "acme", WindowMonth, 0)
	assert.ErrorIs(t, err, ErrUnsupported)
	assert.EqualValues(t, 1, on.Size())
	require.NoError(t, on.Release())

	cfg := mldsaConfig(t, f, identity)
	cfg.RecordIdentity = nil
	off := openConfig(t, cfg)
	_, err = off.Bundle(ctx, BundleRequest{Root: record.RecordID})
	assert.ErrorIs(t, err, ErrUnsupported)
	for _, r := range off.log {
		assert.NotEqual(t, RecordTypeDisclosure, r.Header.RecordType)
	}
}

// An ML-DSA record is answered under the Ed25519 Signer, and an ML-DSA
// requester keeps the reply's octets.
func TestAnMLDSARecordIsRequestedAndTheReplyKept(t *testing.T) {
	ctx := context.Background()
	identity := mldsaIdentity(t, 1)
	responder := openConfig(t, mldsaConfig(t, newFixture(t, "responder", 9), identity))
	record := mustAppend(t, responder, observation("s", `{"n":1}`))
	f := newFixture(t, "requester", 31)
	mine := mldsaIdentity(t, 3)
	requester, err := Open(ctx, mldsaConfig(t, f, mine))
	require.NoError(t, err)
	sent, err := requester.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: record.RecordID}, Coverage: Coverage{ExpectedPin: anchorPin(t, responder)}}, "responder")
	require.NoError(t, err)
	reply := respondAs(t, responder, sent.Message(), "requester")
	mustEnvelope(t, reply)
	recorded, err := requester.RecordResponse(ctx, sent.RecordID, reply.Message, responderKeys(responder, 9))
	require.NoError(t, err)
	require.NoError(t, requester.Release())

	reopened := openConfig(t, mldsaConfig(t, f, mine))
	assertSealedBy(t, reopened, recorded.RecordID, mine)
	held, err := reopened.originals.Get(ctx, recorded.RecordID)
	require.NoError(t, err)
	require.Len(t, held.Artifacts, 1)
	assert.Equal(t, reply.Octets, held.Artifacts[0].Content)
}

func TestAnMLDSARetryKeepsTheEnvelopeTheOriginalsHold(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-a", 1)
	identity := mldsaIdentity(t, 1)
	cfg := mldsaConfig(t, f, identity)
	cfg.Store = &failingStore{Store: cfg.Store, fail: true}
	book := openConfig(t, cfg)
	_, err := book.Append(ctx, observation("s", `{"n":1}`))
	require.Error(t, err)
	record := mustAppend(t, book, observation("s", `{"n":1}`))
	assert.EqualValues(t, 1, book.Size())
	held, err := book.originals.Get(ctx, record.RecordID)
	require.NoError(t, err)
	stored, err := book.store.GetRecord(ctx, record.RecordID)
	require.NoError(t, err)
	assert.Equal(t, held.ProducerEnvelope, stored.Envelope)
}

func TestEd25519RecordsStillVerifyAfterABookTurnsOnMLDSA(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-a", 1)
	before, err := Open(ctx, f.config(t))
	require.NoError(t, err)
	old := mustAppend(t, before, observation("s", `{"n":1}`))
	require.NoError(t, before.Release())

	identity := mldsaIdentity(t, 1)
	book := openConfig(t, mldsaConfig(t, f, identity))
	added := mustAppend(t, book, observation("s", `{"n":2}`))
	assertSealedBy(t, book, added.RecordID, identity)
	held, err := book.originals.Get(ctx, old.RecordID)
	require.NoError(t, err)
	verified, err := emit.VerifyEnvelope(old.RecordID, held.ProducerEnvelope)
	require.NoError(t, err)
	assert.Equal(t, []byte(book.signer.PublicKey()), []byte(verified.PublicKey))
}

func TestARecordIdentityIsMLDSAOnly(t *testing.T) {
	ed, err := emit.NewEd25519SigningIdentity(seededKey(1))
	require.NoError(t, err)
	for name, identity := range map[string]emit.SigningIdentity{"Ed25519": ed, "zero": {}} {
		cfg := newFixture(t, "book-a", 1).config(t)
		cfg.RecordIdentity = &identity
		_, err = Open(context.Background(), cfg)
		assert.ErrorIs(t, err, ErrInvalid, name)

		sf := newShelfFixture(t)
		sf.cfg.RecordIdentity = &identity
		_, err = OpenSQLiteShelf(context.Background(), sf.cfg)
		assert.ErrorIs(t, err, ErrInvalid, name)
	}
}

// Replies, refusals, card statements and unavailability statements stay under
// the Ed25519 Signer, and the pins a requester holds do not move.
func TestAnMLDSABookStillSignsEverythingElseWithItsSigner(t *testing.T) {
	ctx := context.Background()
	identity := mldsaIdentity(t, 1)
	responder := standardHistoryBook(t, &StandardHistorySource{HolderKind: "person", Inputs: dealsOf(nil)}, func(c *Config) {
		c.RecordIdentity = &identity
		c.Originals = trustingOriginals(t, filepath.Join(t.TempDir(), "originals.jsonl"), "book", c.Signer, artifact.TrustMLDSA(identity.PublicKey()))
	})
	keys := responderKeys(responder, 9)
	requester := newFixture(t, "requester", 31).open(t)
	sent, err := requester.Request(ctx, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory, Coverage: Coverage{ExpectedPin: anchorPin(t, responder)}}, "book-sh")
	require.NoError(t, err)
	reply := respondAs(t, responder, sent.Message(), "requester")
	env := mustEnvelope(t, reply)
	assert.Equal(t, keys.Signer, env.Responder)
	_, err = requester.RecordResponse(ctx, sent.RecordID, reply.Message, keys)
	require.NoError(t, err)

	service := newTestReceiptService(5)
	statement, err := RegisterCard(ctx, responder.signer, bytes.Clone(env.Artifact), env, service.registrar(t), service.policy())
	require.NoError(t, err)
	assert.Equal(t, aacwitness.AnchorPass, CheckCardRegistered(env.Artifact, env, [][]byte{statement}, service.policy()).Status)

	refused, _, err := responder.Respond(ctx, jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectRecord, Digest: sent.RecordID}, Coverage: fresh()}), RespondOptions{Policy: policyWith("peers")})
	require.NoError(t, err)
	require.NotNil(t, refused.Refusal)
	assert.Equal(t, keys.Signer, refused.Refusal.KeyID)
	assert.NoError(t, refused.Refusal.Verify())

	at := time.Date(2026, 9, 26, 11, 0, 0, 0, time.UTC)
	record, err := responder.SealUnavailableWindow(ctx, at, at, "outage")
	require.NoError(t, err)
	assertSealedBy(t, responder, record.RecordID, identity)
	decoded, err := evidencerequest.DecodeJSON(record.Header.Statement)
	require.NoError(t, err)
	reading := evidencerequest.RecognizeUnavailableWindow(decoded.(map[string]any), []evidencerequest.RegistrationReceipt{{Time: evidencerequest.ProfileTime(at), Accepted: true}}, keys.Signer)
	assert.True(t, reading.Recognized, reading.Why)
}

func TestAnMLDSABookExportsABundleThatVerifiesWithItsKey(t *testing.T) {
	ctx := context.Background()
	for name, identity := range map[string]emit.SigningIdentity{
		"ML-DSA-65":           mldsaIdentity(t, 1),
		"ML-DSA-87":           mldsa87Identity(t, 2, false),
		"ML-DSA-87, CNSA 2.0": mldsa87Identity(t, 3, true),
	} {
		t.Run(name, func(t *testing.T) {
			book := openConfig(t, mldsaConfig(t, newFixture(t, "book-a", 1), identity))
			record := mustAppend(t, book, observation("s", `{"n":1}`))
			bundle, err := book.Bundle(ctx, BundleRequest{Root: record.RecordID})
			require.NoError(t, err)
			assert.NotEmpty(t, bundle.Disclosure.RecordID)
			decoded, err := decodeJSON(bundle.JSON)
			require.NoError(t, err)
			key := cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(identity.Algorithm()), Pub: identity.PublicKey()}
			strict := func(keys ...cosekey.Key) aacbundle.StrictResult {
				return aacbundle.VerifyStrict(decoded, aacbundle.StrictOptions{RequireSignature: true, Options: aacbundle.Options{CandidateKeys: keys}})
			}
			assert.Equal(t, aacbundle.VerdictValid, strict(key).Verdict)
			assert.NotEqual(t, aacbundle.VerdictValid, strict().Verdict)
			assert.NotEqual(t, aacbundle.VerdictValid, strict(cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(identity.Algorithm()), Pub: mldsaOther(t, identity).PublicKey()}).Verdict)
		})
	}
}

// mldsaOther is another key of identity's algorithm.
func mldsaOther(t *testing.T, identity emit.SigningIdentity) emit.SigningIdentity {
	t.Helper()
	if identity.Algorithm() == emit.AlgorithmMLDSA87 {
		return mldsa87Identity(t, 99, false)
	}
	return mldsaIdentity(t, 99)
}

// A record an earlier ML-DSA key sealed is not exported: the book holds only
// its current public key.
func TestABookDoesNotExportAnotherMLDSAKeysRecords(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-a", 1)
	first, err := Open(ctx, mldsaConfig(t, f, mldsaIdentity(t, 1)))
	require.NoError(t, err)
	record := mustAppend(t, first, observation("s", `{"n":1}`))
	require.NoError(t, first.Release())

	second := openConfig(t, mldsaConfig(t, f, mldsaIdentity(t, 2)))
	size := second.Size()
	checkpoints, err := second.Checkpoints(ctx)
	require.NoError(t, err)
	_, err = second.Bundle(ctx, BundleRequest{Root: record.RecordID})
	assert.ErrorIs(t, err, ErrUnsupported)
	// Refused before anything is written, an anchor included.
	assert.Equal(t, size, second.Size())
	after, err := second.Checkpoints(ctx)
	require.NoError(t, err)
	assert.Len(t, after, len(checkpoints))
	for _, r := range second.log {
		assert.NotEqual(t, RecordTypeDisclosure, r.Header.RecordType)
	}
}

func mldsaShelf(t *testing.T, f *shelfFixture, identity emit.SigningIdentity) *Shelf {
	t.Helper()
	f.cfg.RecordIdentity = &identity
	f.cfg.Originals = trustingOriginals(t, filepath.Join(filepath.Dir(f.path), "originals.jsonl"), "profile", f.cfg.Signer, artifact.TrustMLDSA(identity.PublicKey()))
	return f.open(t)
}

func TestAnMLDSAShelfSealsBothSentEnvelopesAndKeepsEd25519Checkpoints(t *testing.T) {
	ctx := context.Background()
	f := newShelfFixture(t)
	identity := mldsaIdentity(t, 1)
	given := identity
	f.cfg.RecordIdentity = &given
	f.cfg.Originals = trustingOriginals(t, filepath.Join(filepath.Dir(f.path), "originals.jsonl"), "profile", f.cfg.Signer, artifact.TrustMLDSA(identity.PublicKey()))
	shelf := f.open(t)
	// The shelf copied the identity: the caller's later change has no effect.
	given = mldsaIdentity(t, 2)
	c, _ := newStampCadence(t, shelf)
	mustAppend(t, mustOpenBook(t, shelf, "deal/a"), observation("a", "1"))
	mustTick(t, c, tickTime)
	require.NoError(t, c.Migrate(ctx, tickTime.Add(time.Minute)))

	record, sent, err := shelf.SealSent(ctx, sentEntry(sentRecord), "deal-0123456789abcdef/sent")
	require.NoError(t, err)
	journal, err := shelf.Journal(ctx)
	require.NoError(t, err)
	assertSealedBy(t, journal, record.RecordID, identity)
	_, err = emit.VerifyEnvelopeWithKeys(sent.CapsuleID, sent.Envelope, identity.PublicKey())
	require.NoError(t, err)

	cp, err := journal.Checkpoint(ctx)
	require.NoError(t, err)
	assert.Equal(t, shelfCheckpointKey(f), cp.KeyID)

	bad := f.cfg
	require.NoError(t, shelf.Release())
	bad.CheckpointKey = bad.CheckpointKey[:31]
	reopened, err := OpenSQLiteShelf(ctx, bad)
	if err == nil {
		t.Cleanup(func() { _ = reopened.Release() })
		_, err = reopened.Open(ctx, "deal-a")
	}
	assert.Error(t, err)
}

func TestAWindowChainKeepsOneRecordKey(t *testing.T) {
	ctx := context.Background()
	identity, other := mldsaIdentity(t, 1), mldsaIdentity(t, 2)
	policy := &WindowPolicy{Period: WindowMonth, Base: "acme", Since: utc(2026, 10, 1)}

	t.Run("an ML-DSA chain rolls and verifies", func(t *testing.T) {
		f := newShelfFixture(t)
		f.cfg.Window = policy
		shelf := mldsaShelf(t, f, identity)
		_, _, err := shelf.Current(ctx)
		require.NoError(t, err)
		f.clock.t = utc(2026, 11, 2)
		_, _, err = shelf.Current(ctx)
		require.NoError(t, err)
		f.clock.t = utc(2026, 12, 2)
		_, _, err = shelf.Current(ctx)
		require.NoError(t, err)
		chain, err := shelf.WindowChain(ctx, "2026-10", "2026-11", WindowChainOptions{})
		require.NoError(t, err)
		_, findings := VerifyWindowChain(chain, VerifyChainOptions{CheckpointKey: shelfCheckpointKey(f), ProducerKeys: [][]byte{identity.PublicKey()}})
		assert.Empty(t, findings)
	})

	for name, change := range map[string]struct{ from, to *emit.SigningIdentity }{
		"turned on":   {nil, &identity},
		"turned off":  {&identity, nil},
		"another key": {&identity, &other},
	} {
		t.Run(name, func(t *testing.T) {
			f := newShelfFixture(t)
			f.cfg.Window = policy
			f.cfg.Originals = trustingOriginals(t, filepath.Join(filepath.Dir(f.path), "originals.jsonl"), "profile", f.cfg.Signer, artifact.TrustMLDSA(identity.PublicKey()))
			f.cfg.RecordIdentity = change.from
			shelf := f.open(t)
			book, _, err := shelf.Current(ctx)
			require.NoError(t, err)
			size := book.Size()
			require.NoError(t, shelf.Release())

			f.cfg.RecordIdentity = change.to
			shelf = f.open(t)
			f.clock.t = utc(2026, 11, 2)
			_, _, err = shelf.Current(ctx)
			assert.ErrorIs(t, err, ErrInvalid)
			old, _, err := shelf.WindowBook(ctx, "2026-10")
			require.NoError(t, err)
			assert.Equal(t, size, old.Size(), "no window_close was written")
			_, err = old.Append(ctx, observation("s", `{"n":1}`))
			assert.ErrorIs(t, err, ErrInvalid)
		})
	}
}

func TestAnMLDSAShelfHandsBundlesThatVerifyWithItsKey(t *testing.T) {
	ctx := context.Background()
	identity := mldsaIdentity(t, 1)
	shelf := mldsaShelf(t, newShelfFixture(t), identity)
	c, _ := newCadence(t, shelf)
	a := mustOpenBook(t, shelf, "deal/a")
	mustAppend(t, a, observation("a", "1"))
	first := mustTick(t, c, tickTime)
	mustAppend(t, a, observation("a", "2"))
	mustTick(t, c, first.DueNext)
	anchor, err := c.StandardHistoryAnchor(ctx, 0)
	require.NoError(t, err)
	bundles, err := c.StandardHistoryBundles(ctx, anchor, StandardHistoryBundleRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, bundles)
	key := cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(identity.Algorithm()), Pub: identity.PublicKey()}
	for id, bundle := range bundles {
		decoded, err := decodeJSON(bundle.JSON)
		require.NoError(t, err)
		result := aacbundle.VerifyStrict(decoded, aacbundle.StrictOptions{RequireSignature: true, Options: aacbundle.Options{CandidateKeys: []cosekey.Key{key}}})
		assert.NotEqual(t, aacbundle.VerdictInvalid, result.Verdict, id)
	}
}

func TestAWindowChainFollowsTheKeyNotTheKid(t *testing.T) {
	ctx := context.Background()
	plain, cnsa := mldsa87Identity(t, 1, false), mldsa87Identity(t, 1, true)
	f := newShelfFixture(t)
	f.cfg.Window = &WindowPolicy{Period: WindowMonth, Base: "acme", Since: utc(2026, 10, 1)}
	shelf := mldsaShelf(t, f, plain)
	_, _, err := shelf.Current(ctx)
	require.NoError(t, err)
	require.NoError(t, shelf.Release())
	f.cfg.RecordIdentity = &cnsa
	shelf = f.open(t)
	f.clock.t = utc(2026, 11, 2)
	_, _, err = shelf.Current(ctx)
	assert.NoError(t, err)
}

func TestABatchWithOlderMLDSAHistoryDisclosesNothing(t *testing.T) {
	ctx := context.Background()
	f := newShelfFixture(t)
	shelf := mldsaShelf(t, f, mldsaIdentity(t, 1))
	mustAppend(t, mustOpenBook(t, shelf, "deal/b"), observation("b", "1"))
	require.NoError(t, shelf.Release())
	f.cfg.RecordIdentity = nil
	shelf = f.open(t)
	c, _ := newCadence(t, shelf)
	a, b := mustOpenBook(t, shelf, "deal/a"), mustOpenBook(t, shelf, "deal/b")
	mustAppend(t, a, observation("a", "1"))
	first := mustTick(t, c, tickTime)
	mustAppend(t, a, observation("a", "2"))
	mustTick(t, c, first.DueNext)
	anchor, err := c.StandardHistoryAnchor(ctx, 0)
	require.NoError(t, err)
	require.Len(t, anchor.Extents, 2)
	_, err = c.StandardHistoryBundles(ctx, anchor, StandardHistoryBundleRequest{})
	assert.ErrorIs(t, err, ErrUnsupported)
	for _, book := range []*Book{a, b} {
		for _, r := range book.log {
			assert.NotEqual(t, RecordTypeDisclosure, r.Header.RecordType)
		}
	}
}

func TestAnMLDSABookBuildsAReportThatVerifiesWithItsKey(t *testing.T) {
	ctx := context.Background()
	f := newPackFixture(t, true)
	identity := mldsaIdentity(t, 1)
	f.requester = openConfig(t, mldsaConfig(t, newFixture(t, "requester", 30), identity))
	recorded, statement := f.record(t, "requester-1")
	require.Equal(t, OutcomeArtifact, statement.Outcome, statement.Failure)

	report, err := f.requester.ReportFromDerivation(ctx, recorded.RecordID, evaluatePack, ReportOptions{Derivation: f.id})
	require.NoError(t, err)
	decoded, err := decodeJSON(report.Bundle.JSON)
	require.NoError(t, err)
	key := cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(identity.Algorithm()), Pub: identity.PublicKey()}
	strict := func(keys ...cosekey.Key) aacbundle.StrictResult {
		return aacbundle.VerifyStrict(decoded, aacbundle.StrictOptions{RequireSignature: true, Options: aacbundle.Options{CandidateKeys: keys}})
	}
	assert.Equal(t, aacbundle.VerdictValid, strict(key).Verdict)
	assert.NotEqual(t, aacbundle.VerdictValid, strict().Verdict)
}

// A SCITT book's bundle carries no Producer Envelope, so an ML-DSA record would
// leave it unsigned.
func TestAnMLDSASCITTBookExportsNoBundle(t *testing.T) {
	book := scittBook(t)
	record := mustAppend(t, book, observation("s", `{"n":1}`))
	identity := mldsaIdentity(t, 1)
	book.recordIdentity = &identity
	size := book.Size()
	_, err := book.Bundle(context.Background(), BundleRequest{Root: record.RecordID})
	assert.ErrorIs(t, err, ErrUnsupported)
	assert.Equal(t, size, book.Size())
}

func TestAnMLDSARequesterBuildsAWindowReportThatVerifies(t *testing.T) {
	ctx := context.Background()
	r := newWindowReport(t)
	identity := mldsaIdentity(t, 1)
	r.requester = openConfig(t, mldsaConfig(t, newFixture(t, "requester", 30), identity))
	chain, err := r.holder.WindowChain(ctx, "2026-10", "2026-12", WindowChainOptions{})
	require.NoError(t, err)
	opts := VerifyChainOptions{CheckpointKey: r.keys.Checkpoint}
	chainRecord, err := r.requester.RecordWindowChain(ctx, chain, opts)
	require.NoError(t, err)
	var responses []string
	for i, label := range []string{"2026-10", "2026-11", "2026-12"} {
		responses = append(responses, r.answer(t, label, i+1).RecordID)
	}
	report, err := r.requester.ReportFromWindows(ctx, chainRecord.RecordID, responses, evaluateWindows(responses),
		ReportOptions{Derivation: r.pack}, VerifyChainOptions{})
	require.NoError(t, err)

	decoded, err := decodeJSON(report.Bundle.JSON)
	require.NoError(t, err)
	key := cosekey.Key{Kty: cosekey.KtyAKP, Alg: int64(identity.Algorithm()), Pub: identity.PublicKey()}
	strict := aacbundle.VerifyStrict(decoded, aacbundle.StrictOptions{RequireSignature: true, Options: aacbundle.Options{CandidateKeys: []cosekey.Key{key}}})
	assert.NotEqual(t, aacbundle.VerdictInvalid, strict.Verdict)
	coverage, err := VerifyReportCoverage(report.Bundle.JSON, CoverageOptions{CheckpointKey: r.keys.Checkpoint})
	require.NoError(t, err)
	assert.Empty(t, coverage.Findings)
}

// A damaged signature under the book's own key is corruption, not a key change.
func TestADamagedMLDSASignatureIsNotReportedAsAnotherKey(t *testing.T) {
	ctx := context.Background()
	book := openConfig(t, mldsaConfig(t, newFixture(t, "book-a", 1), mldsaIdentity(t, 1)))
	record := mustAppend(t, book, observation("s", `{"n":1}`))
	book.store = damagedEnvelopes{Store: book.store}
	_, err := book.Bundle(ctx, BundleRequest{Root: record.RecordID})
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrUnsupported)
}

// damagedEnvelopes returns each record with the last byte of its envelope, a
// signature byte, flipped.
type damagedEnvelopes struct{ Store }

func (d damagedEnvelopes) GetRecord(ctx context.Context, id string) (StoredRecord, error) {
	stored, err := d.Store.GetRecord(ctx, id)
	if err == nil && len(stored.Envelope) > 0 {
		stored.Envelope = bytes.Clone(stored.Envelope)
		stored.Envelope[len(stored.Envelope)-1] ^= 1
	}
	return stored, err
}

// A pinned anchor's bundle is judged by what it carries: another key's record
// after it does not refuse it, and one under it is refused before any write.
func TestAPinnedBundleIsJudgedByWhatItCarries(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, "book-a", 1)
	first, err := Open(ctx, mldsaConfig(t, f, mldsaIdentity(t, 1)))
	require.NoError(t, err)
	older := mustAppend(t, first, observation("s", `{"n":1}`))
	early, err := first.Bundle(ctx, BundleRequest{Root: older.RecordID})
	require.NoError(t, err)
	require.NoError(t, first.Release())

	middle, err := Open(ctx, mldsaConfig(t, f, mldsaIdentity(t, 2)))
	require.NoError(t, err)
	later := mustAppend(t, middle, observation("s", `{"n":2}`))
	require.NoError(t, middle.Release())

	book := openConfig(t, mldsaConfig(t, f, mldsaIdentity(t, 1)))
	_, err = book.Bundle(ctx, BundleRequest{Root: older.RecordID, At: &early.Anchor})
	require.NoError(t, err)
	size := book.Size()
	_, err = book.Bundle(ctx, BundleRequest{Root: later.RecordID})
	assert.ErrorIs(t, err, ErrUnsupported)
	assert.Equal(t, size, book.Size())
}
