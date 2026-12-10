// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	aacbundle "github.com/action-state-group/agent-action-capsule/go/bundle"
	"github.com/action-state-group/agent-action-capsule/go/canonical"
	"github.com/action-state-group/agent-action-capsule/go/cosekey"
	"github.com/action-state-group/agent-action-capsule/go/disclosure"
	emit "github.com/action-state-group/capsule-emit/go"

	"github.com/action-state-group/capsule-emit/go/artifact"
)

// PayloadsMode is the disclosure record's payloads claim.
type PayloadsMode string

const (
	PayloadsAll      PayloadsMode = "all"
	PayloadsSelected PayloadsMode = "selected"
)

// HeaderMember is the AAC disclosure member that carries a record header.
const HeaderMember = "agent_input"

// Bundle extension keys this package writes. Extensions are integrity-covered
// by the bundle digest and uninterpreted by the neutral bundle verifier.
const (
	ExtensionPayloads  = "evidencebook/payloads"
	ExtensionInclusion = "evidencebook/inclusion"
	ExtensionSubject   = "evidencebook/subject"
)

// DefaultClosureDepth is the citation depth a bundle follows from its root.
const DefaultClosureDepth = 2

// BundleRequest selects what a bundle carries and how much it discloses.
type BundleRequest struct {
	Root string
	// Include adds records to the selected set beyond the root's closure.
	Include []string
	// ClosureDepth is how many link hops to follow from Root; zero selects
	// DefaultClosureDepth.
	ClosureDepth int
	// Payloads is the disclosure claim for the selected set: all carries
	// every payload of every selected record (refused if any is unavailable),
	// selected carries those not withheld.
	Payloads PayloadsMode
	// WithholdPayloads carries headers only: every payload of the selected
	// set is withheld with its digest.
	WithholdPayloads bool
	// DiscloseHeld carries the payload of a selected held_bundle record (a
	// peer bundle a Close relied on: the counterparty's own account).
	// Without it, under payloads=selected, that payload is withheld with its
	// digest, and payloads=all is refused, since it cannot withhold: a
	// bundle discloses no more of the counterparty than it did before
	// held_bundle existed. With it, Withhold and WithholdPayloads still
	// withhold it under payloads=selected.
	DiscloseHeld bool
	// Suppress names disclosure members left out of the overlay; suppressing
	// HeaderMember leaves every disclosed header as withheld-with-digest. A
	// header carried inside its capsule (RecordHeaderMember) is part of the
	// capsule's committed bytes, so it travels whatever Suppress says. For
	// such a record, suppressing agent_input or agent_output also withholds
	// the original bound to it (unless another, unsuppressed member is bound
	// to the same bytes).
	Suppress []string
	// RefuseInlineHeaders refuses a bundle that suppresses HeaderMember while
	// carrying a record its caller sealed (AppendCapsule), whose header
	// travels inside its capsule whatever Suppress says (evidencebook#1334):
	// the refusal names those records. Without it the bundle is built and its
	// disclosure statement and Bundle.InlineHeaders list them.
	RefuseInlineHeaders bool
	// Withhold names payload digests this disclosure does not carry.
	Withhold []string
	// At pins the coverage anchor; nil checkpoints the book now.
	At *Checkpoint
	// DisclosureRecordedElsewhere leaves the book unchanged: the bundle is
	// built and returned, and no disclosure record is appended (Bundle's
	// Disclosure is then the zero Record). It is for a host that records the
	// disclosure itself, outside this book, as a book that holds only one
	// profile's records must (an x-deal-v1 deal book: a disclosure record in
	// it is not an x-deal-v1 record, and every later report of the book
	// would refuse it). It requires At, so the anchor is a checkpoint the
	// book already has and nothing is written.
	DisclosureRecordedElsewhere bool
	// ConductPacks are the pack ids the book's owner holds as conduct packs
	// (scope.kind conduct): private, judged only for the owner. A scoped
	// bundle whose selected set holds a record of any type whose subject_ref
	// names one, or a Result claim whose contract_ref does, is refused unless
	// OwnerCopy is set. The kind is local policy, written into no
	// record.
	ConductPacks []string
	// OwnerCopy marks a bundle that stays with the book's owner, so it may
	// carry a conduct record.
	OwnerCopy bool
	// Extensions are further extension blocks, by kind. producer-key/v1
	// is set through ProducerKey and composed/v1 is agent-action-capsule's
	// own, so both are refused here.
	Extensions map[string]json.RawMessage
	// ProducerKey, a raw 32-byte Ed25519 public key, declares the bundle's
	// producer key (the producer-key/v1 extension).
	ProducerKey ed25519.PublicKey
	// Witnesses are witness receipts for the anchor, as checkpoint.witnesses
	// entries (ts_url, entry_hash, receipt_b64, leaf_index, tree_size): the
	// bundle carries them in checkpoint.witnesses. The anchor must therefore
	// be known when the receipts are made: At is required with them. Each is
	// checked against the anchor's signed checkpoint under WitnessDirectory
	// before the bundle is built; one that does not verify, or any receipt
	// without a directory, is ErrInvalid. At most MaxReplyReceipts.
	Witnesses []json.RawMessage
	// WitnessDirectory names the witnesses and keys Witnesses are checked
	// under (capsule-emit's witnesses.json rows; see ParseWitnessDirectory).
	// This check is the producer's; a reader checks the receipts again
	// under its own directory.
	WitnessDirectory []WitnessRow

	// handover is a standard_history handover (StandardHistoryBundle): the
	// caller has chosen the whole selected set (Include), so the root brings
	// no link hops, and the interval starts at seq 1 whatever is selected,
	// since coverage is shown from the first leaf.
	handover bool
}

// Bundle is a portable, self-verifying Evidence Bundle v2 plus the disclosure
// record the book committed about it.
type Bundle struct {
	JSON       []byte
	Digest     string
	Anchor     Checkpoint
	Disclosure Record
	// InlineHeaders are the carried records whose header travels inline
	// despite a suppressed HeaderMember (see DisclosureStatement); empty when
	// the request did not suppress it.
	InlineHeaders []string
	// DisclosureEntry is, for a request with DisclosureRecordedElsewhere,
	// the disclosure record this book would have appended: the host appends
	// it where it records the disclosure, such as the current window's book
	// for a bundle of an earlier window in its grace (evidencebook#807). Its
	// statement names the bundle's digest and its anchor; it cites every
	// record the bundle discloses. The cited records and the anchor are this
	// book's, so a bundle of the other book that walks into the entry
	// declares them missing (records_mode declared_incomplete). The book
	// it goes in must take an ordinary record: a window in its grace, or
	// one that has ended, refuses it with ErrWindowClosed. Nil otherwise.
	DisclosureEntry *Entry
}

// WithheldItem names material committed but not carried, always with its digest.
type WithheldItem struct {
	RecordID          string         `json:"record_id"`
	Member            string         `json:"member,omitempty"`
	PayloadCommitment string         `json:"payload_commitment,omitempty"`
	Digest            string         `json:"digest"`
	RetentionState    RetentionState `json:"retention_state,omitempty"`
}

// DisclosureStatement is the body of a disclosure record (Evidence Layer §6.2).
type DisclosureStatement struct {
	BundleDigest     string         `json:"bundle_digest"`
	Anchor           string         `json:"anchor"`
	Payloads         PayloadsMode   `json:"payloads"`
	SuppressedFields []string       `json:"suppressed_fields"`
	Withheld         []WithheldItem `json:"withheld"`
	// InlineHeaders lists, when the request suppresses HeaderMember, every
	// carried record whose header travels inline in its capsule despite the
	// suppress (a caller-sealed record), so a bundle that looks withheld is
	// never read as content-free (evidencebook#1334).
	InlineHeaders []string `json:"inline_headers,omitempty"`
}

type completenessClaim struct {
	ClosureDepth     int          `json:"closure_depth"`
	RecordsMode      string       `json:"records_mode"`
	PayloadsMode     PayloadsMode `json:"payloads_mode"`
	SuppressedFields []string     `json:"suppressed_fields"`
	Missing          []string     `json:"missing"`
}

type producerReport struct {
	Producer string   `json:"producer"`
	Checks   []string `json:"checks"`
}

// bundleWireCheckpoint is BundleCheckpoint with the receipts the bundle
// carries; the public type stays the checkpoint a verifier read, whose
// receipts are VerifiedBundle.Witnesses.
type bundleWireCheckpoint struct {
	BundleCheckpoint
	Witnesses []json.RawMessage `json:"witnesses,omitempty"`
}

type bundleWire struct {
	BundleVersion string                                `json:"bundle_version"`
	BundleKind    string                                `json:"bundle_kind"`
	Root          string                                `json:"root"`
	Records       []json.RawMessage                     `json:"records"`
	Completeness  completenessClaim                     `json:"completeness"`
	Certificate   *CompletenessCertificate              `json:"completeness_certificate,omitempty"`
	Checkpoint    *bundleWireCheckpoint                 `json:"checkpoint,omitempty"`
	Disclosures   map[string]map[string]json.RawMessage `json:"disclosures"`
	Extensions    map[string]json.RawMessage            `json:"extensions,omitempty"`
	Verification  producerReport                        `json:"verification"`
}

// Bundle resolves the root's citation closure, constructs the disclosure,
// asks the substrate for interval and membership evidence under one anchor,
// and returns a portable bundle. It then commits a disclosure record citing
// every record whose header or payload the bundle disclosed.
func (b *Book) Bundle(ctx context.Context, req BundleRequest) (Bundle, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.bundleLocked(ctx, req)
}

func (b *Book) bundleLocked(ctx context.Context, req BundleRequest) (Bundle, error) {
	if req.DisclosureRecordedElsewhere && req.At == nil {
		return Bundle{}, fmt.Errorf("%w: a bundle whose disclosure is recorded elsewhere needs At, a checkpoint the book has: it writes nothing", ErrInvalid)
	}
	if req.Payloads == "" {
		req.Payloads = PayloadsSelected
	}
	if req.Payloads != PayloadsAll && req.Payloads != PayloadsSelected {
		return Bundle{}, fmt.Errorf("%w: payloads must be all or selected", ErrInvalid)
	}
	if req.ClosureDepth == 0 {
		req.ClosureDepth = DefaultClosureDepth
	}
	if req.Payloads == PayloadsAll && len(req.Withhold) > 0 {
		return Bundle{}, fmt.Errorf("%w: payloads=all cannot withhold payloads", ErrInvalid)
	}
	callerExtensions, err := checkBundleRequest(&req)
	if err != nil {
		return Bundle{}, err
	}
	if err := checkConductPacks(req.ConductPacks); err != nil {
		return Bundle{}, err
	}
	depth := req.ClosureDepth
	if req.handover {
		depth = 0
	}
	selected, missing, err := b.closureLocked(req.Root, depth)
	if err != nil {
		return Bundle{}, err
	}
	for _, id := range req.Include {
		if _, ok := b.records[id]; !ok {
			return Bundle{}, fmt.Errorf("%w: included record %s", ErrNotFound, id)
		}
		selected[id] = struct{}{}
	}
	for id := range selected {
		if err := b.refuseConductLocked(id, req); err != nil {
			return Bundle{}, err
		}
	}
	_, viaProducer := b.commitments.(interface {
		proofSnapshot(context.Context, Checkpoint) (*proofSnapshot, error)
	})
	// Only a CLL book's bundle carries Producer Envelopes, so only it can
	// carry ML-DSA records' signatures.
	if !viaProducer && b.recordIdentity != nil {
		return Bundle{}, fmt.Errorf("%w: this substrate's bundle carries no Producer Envelope, so ML-DSA records cannot be exported in it", ErrUnsupported)
	}
	// A new anchor writes, so what the bundle will carry under it is checked
	// first; records the anchor adds are signed by this identity. A pinned
	// anchor writes nothing, and the check below covers it.
	if req.At == nil {
		var carries []string
		if viaProducer {
			first := uint64(len(b.log))
			for id := range selected {
				first = min(first, b.records[id].Seq)
			}
			if req.handover {
				first = 1
			}
			carries = b.recordIDsLocked(uint64(len(b.log)))[first-1:]
		} else {
			carries = slices.Collect(maps.Keys(selected))
		}
		if err := b.refuseBundleExport(ctx, carries); err != nil {
			return Bundle{}, err
		}
	}
	anchor, err := b.anchorLocked(ctx, req.At)
	if err != nil {
		return Bundle{}, err
	}
	if err := verifyCarriedReceipts(anchor.Statement, req.Witnesses, req.WitnessDirectory); err != nil {
		return Bundle{}, err
	}
	first := anchor.Entries
	if req.handover {
		first = 1
	}
	for id := range selected {
		seq := b.records[id].Seq
		if !anchor.Covers(seq) {
			return Bundle{}, fmt.Errorf("%w: record %s (seq %d) under %s", ErrNotCovered, id, seq, anchor.ID)
		}
		first = min(first, seq)
	}

	wire := bundleWire{
		BundleVersion: "2", BundleKind: "evidence-bundle/v2", Root: req.Root,
		Disclosures:  make(map[string]map[string]json.RawMessage),
		Extensions:   make(map[string]json.RawMessage),
		Verification: producerReport{Producer: DefaultDeveloper, Checks: []string{"graph_closure", "interval_coverage", "per_record_membership"}},
	}
	// A CLL book's bundle is built by agent-action-capsule's producer, which
	// carries every record in [first, tip]. Any other substrate (a SCITT
	// receipt book) has no ordered log for it to read and keeps the book's
	// own assembly.
	var carried []string
	snapshotter, viaProducer := b.commitments.(interface {
		proofSnapshot(context.Context, Checkpoint) (*proofSnapshot, error)
	})
	var snapshot *proofSnapshot
	if viaProducer {
		if snapshot, err = snapshotter.proofSnapshot(ctx, anchor); err != nil {
			return Bundle{}, err
		}
		for _, r := range b.log[first-1 : anchor.Entries] {
			carried = append(carried, r.RecordID)
		}
	} else {
		interval, err := b.commitments.ProveInterval(ctx, first, anchor)
		switch {
		case err == nil:
			wire.Certificate = &interval.Certificate
			wire.Checkpoint = &bundleWireCheckpoint{BundleCheckpoint: interval.Checkpoint, Witnesses: req.Witnesses}
			for seq := first; seq <= anchor.Entries; seq++ {
				carried = append(carried, b.log[seq-1].RecordID)
			}
		case errors.Is(err, ErrUnsupported):
			if len(req.Witnesses) > 0 {
				return Bundle{}, fmt.Errorf("%w: this substrate's bundle has no checkpoint to carry witness receipts", ErrInvalid)
			}
			inclusion := make(map[string]InclusionEvidence)
			for id := range selected {
				if inclusion[id], err = b.commitments.ProveInclusion(ctx, b.records[id].Seq, anchor); err != nil {
					return Bundle{}, err
				}
				carried = append(carried, id)
			}
			sort.Slice(carried, func(i, j int) bool { return b.records[carried[i]].Seq < b.records[carried[j]].Seq })
			if wire.Extensions[ExtensionInclusion], err = json.Marshal(inclusion); err != nil {
				return Bundle{}, err
			}
		default:
			return Bundle{}, err
		}
	}

	// Refused before the disclosure record below is written.
	if err := b.refuseBundleExport(ctx, carried); err != nil {
		return Bundle{}, err
	}

	// Only the selected set is ever disclosed. Other records in the interval
	// ride along as digest-only capsules so membership can be proved.
	disclosed := slices.DeleteFunc(slices.Clone(carried), func(id string) bool { _, ok := selected[id]; return !ok })
	statement := DisclosureStatement{Anchor: anchor.ID, Payloads: req.Payloads, SuppressedFields: append([]string{}, req.Suppress...), Withheld: []WithheldItem{}}
	payloads := make(map[string]string)
	// A record its caller sealed (AppendCapsule) carries its header inside
	// its capsule, so the header travels with the capsule: it is neither
	// disclosed in the overlay nor listed as withheld.
	inline := make(map[string]bool)
	var inlineIDs []string
	capsules := make(map[string]json.RawMessage, len(carried))
	for _, id := range carried {
		stored, err := b.storedLocked(ctx, id)
		if err != nil {
			return Bundle{}, err
		}
		capsules[id] = stored.Capsule
		wire.Records = append(wire.Records, stored.Capsule)
		if _, inline[id], err = inlineHeader(stored.Capsule); err != nil {
			return Bundle{}, fmt.Errorf("%w: capsule %s: %v", ErrCorrupt, id, err)
		}
		if inline[id] {
			if err := b.refuseConductLocked(id, req); err != nil {
				return Bundle{}, err
			}
			inlineIDs = append(inlineIDs, id)
		}
		if !slices.Contains(disclosed, id) && !inline[id] {
			statement.Withheld = append(statement.Withheld, WithheldItem{RecordID: id, Member: HeaderMember, Digest: digestBytes(stored.Header)})
		}
	}
	if slices.Contains(req.Suppress, HeaderMember) && len(inlineIDs) > 0 {
		if req.RefuseInlineHeaders {
			return Bundle{}, fmt.Errorf("%w: suppressing %s cannot withhold the header of a record its caller sealed, which travels inside its capsule: %s", ErrInvalid, HeaderMember, strings.Join(inlineIDs, ", "))
		}
		statement.InlineHeaders = inlineIDs
	}
	bound := make(map[string]map[string][]string)
	for _, id := range disclosed {
		stored, err := b.storedLocked(ctx, id)
		if err != nil {
			return Bundle{}, err
		}
		switch {
		case inline[id]:
		case slices.Contains(req.Suppress, HeaderMember):
			statement.Withheld = append(statement.Withheld, WithheldItem{RecordID: id, Member: HeaderMember, Digest: digestBytes(stored.Header)})
		default:
			wire.Disclosures[id] = map[string]json.RawMessage{HeaderMember: stored.Header}
		}
		// A caller-sealed record's originals bound to its capsule's
		// agent_input or agent_output digest are also disclosed as those
		// members, so a neutral verifier matches them against the capsule.
		var members map[string][]string
		if inline[id] {
			if members, err = b.boundMembersLocked(ctx, id); err != nil {
				return Bundle{}, err
			}
		}
		bound[id] = members
		for _, digest := range b.records[id].Header.PayloadCommitments {
			// Suppressing every member an original is bound to withholds its
			// bytes too, not only the overlay member.
			suppressed := len(members[digest]) > 0 && !slices.ContainsFunc(members[digest], func(m string) bool { return !slices.Contains(req.Suppress, m) })
			if req.WithholdPayloads || slices.Contains(req.Withhold, digest) || suppressed {
				if req.Payloads == PayloadsAll {
					return Bundle{}, fmt.Errorf("%w: payloads=all cannot withhold payloads", ErrInvalid)
				}
				statement.Withheld = append(statement.Withheld, WithheldItem{RecordID: id, PayloadCommitment: digest, Digest: digest})
				continue
			}
			if b.records[id].Header.RecordType == RecordTypeHeldBundle && !req.DiscloseHeld {
				if req.Payloads == PayloadsAll {
					return Bundle{}, fmt.Errorf("%w: payloads=all would disclose held peer bundle %s; set DiscloseHeld to disclose it", ErrInvalid, id)
				}
				statement.Withheld = append(statement.Withheld, WithheldItem{RecordID: id, PayloadCommitment: digest, Digest: digest})
				continue
			}
			data, err := b.resolveLocked(ctx, id, digest)
			var unavailable *UnavailableError
			if errors.As(err, &unavailable) {
				if req.Payloads == PayloadsAll {
					return Bundle{}, fmt.Errorf("%w: payloads=all but %s is %s", ErrInvalid, digest, unavailable.State)
				}
				statement.Withheld = append(statement.Withheld, WithheldItem{RecordID: id, PayloadCommitment: digest, Digest: digest, RetentionState: unavailable.State})
				continue
			}
			if err != nil {
				return Bundle{}, err
			}
			payloads[digest] = base64.RawURLEncoding.EncodeToString(data)
			for _, member := range members[digest] {
				if slices.Contains(req.Suppress, member) || !json.Valid(data) {
					continue
				}
				if wire.Disclosures[id] == nil {
					wire.Disclosures[id] = map[string]json.RawMessage{}
				}
				wire.Disclosures[id][member] = data
			}
		}
	}
	if req.Payloads == PayloadsAll {
		if err := revealsEveryMember(disclosed, capsules, wire.Disclosures, bound, req.Suppress); err != nil {
			return Bundle{}, err
		}
	}
	if len(payloads) > 0 {
		if wire.Extensions[ExtensionPayloads], err = json.Marshal(payloads); err != nil {
			return Bundle{}, err
		}
	}
	for key, value := range req.Extensions {
		wire.Extensions[key] = value
	}
	var data []byte
	if viaProducer {
		if data, err = b.produceLocked(ctx, snapshot, req, first, wire, callerExtensions); err != nil {
			return Bundle{}, err
		}
	} else {
		if req.ProducerKey != nil {
			if wire.Extensions[producerKeyKind], err = json.Marshal(map[string]string{"public_key": hex.EncodeToString(req.ProducerKey)}); err != nil {
				return Bundle{}, err
			}
		}
		if len(wire.Extensions) == 0 {
			wire.Extensions = nil
		}
		wire.Completeness = completenessClaim{ClosureDepth: req.ClosureDepth, RecordsMode: "complete", PayloadsMode: req.Payloads, SuppressedFields: statement.SuppressedFields, Missing: missing}
		if len(missing) > 0 {
			wire.Completeness.RecordsMode = "declared_incomplete"
		}
		if data, err = canonicalJSON(wire); err != nil {
			return Bundle{}, err
		}
	}
	if len(req.Witnesses) > 0 {
		// The receipts joined the bundle after the producer's own check, so
		// the final bytes are read once more as a reader reads them; a
		// refusal leaves the book unchanged.
		if _, err := VerifyBundle(data); err != nil {
			return Bundle{}, fmt.Errorf("%w: the bundle with its witness receipts does not verify: %v", ErrInvalid, err)
		}
	}
	statement.BundleDigest = digestBytes(data)
	body, err := json.Marshal(statement)
	if err != nil {
		return Bundle{}, err
	}
	links := make([]Link, 0, len(disclosed))
	for _, id := range disclosed {
		links = append(links, Link{Type: Cites, Target: id})
	}
	entry := Entry{RecordType: RecordTypeDisclosure, EpistemicType: ProducerClaim, Links: links, Statement: body}
	if req.DisclosureRecordedElsewhere {
		return Bundle{JSON: data, Digest: statement.BundleDigest, Anchor: anchor, DisclosureEntry: &entry, InlineHeaders: statement.InlineHeaders}, nil
	}
	record, err := b.appendLocked(ctx, entry)
	if err != nil {
		return Bundle{}, err
	}
	return Bundle{JSON: data, Digest: statement.BundleDigest, Anchor: anchor, Disclosure: record, InlineHeaders: statement.InlineHeaders}, nil
}

// checkConductPacks refuses a pack id that could never match: a Result's
// reference is cut at its first "@", so an id still holding the version
// ("asg/everyday-rules@1") would silently protect nothing.
func checkConductPacks(packs []string) error {
	for _, p := range packs {
		if p == "" || strings.Contains(p, "@") {
			return fmt.Errorf("%w: conduct pack %q must be a pack id, without a version", ErrInvalid, p)
		}
	}
	return nil
}

// refuseConductLocked refuses a bundle that would carry a record citing a
// conduct pack to anyone but the book's owner (Terms Pack Studio PRD v5 §13:
// a conduct pack never appears in a scoped bundle sent to a counterparty).
// Whatever its record_type, a record whose subject_ref names a listed pack is
// refused, and so is any record whose statement holds a claim whose
// contract_ref does. It checks the records the bundle discloses (root,
// closure and Include alike); a record the book's caller sealed with its
// header inside its capsule is checked wherever it sits in the carried
// interval, since that header travels with the capsule whether or not it is
// selected.
func (b *Book) refuseConductLocked(id string, req BundleRequest) error {
	if req.OwnerCopy || len(req.ConductPacks) == 0 {
		return nil
	}
	pack, err := conductPackCited(id, b.records[id].Header, req.ConductPacks)
	if err != nil {
		return err
	}
	if pack != "" {
		return fmt.Errorf("%w: %s %s cites conduct pack %s, which is private to the book's owner and never goes into a bundle for anyone else", ErrInvalid, b.records[id].Header.RecordType, id, pack)
	}
	return nil
}

// conductPackCited returns the listed conduct pack a record's header cites,
// or "" for none. A record names its pack in its subject_ref and in any
// contract_ref member of its statement (a Result's claims carry one each),
// "<pack_id>@<pack_version>"; the owner says which pack ids are conduct. A
// statement that cannot be read is an error, so a caller that must not serve
// what it cannot classify fails closed.
func conductPackCited(id string, h Header, packs []string) (string, error) {
	refs := []string{h.SubjectRef}
	if len(h.Statement) > 0 {
		var statement any
		if err := json.Unmarshal(h.Statement, &statement); err != nil {
			return "", fmt.Errorf("%w: %s %s: statement is not JSON: %v", ErrCorrupt, h.RecordType, id, err)
		}
		var err error
		if refs, err = appendContractRefs(refs, statement); err != nil {
			return "", fmt.Errorf("%w: %s %s", err, h.RecordType, id)
		}
	}
	for _, ref := range refs {
		pack, _, _ := strings.Cut(ref, "@")
		if pack != "" && slices.Contains(packs, pack) {
			return pack, nil
		}
	}
	return "", nil
}

// appendContractRefs adds every string value under a "contract_ref" key
// (matched without regard to case, as a typed decode would), at any depth of
// a decoded statement. A contract_ref that is not a string cannot be
// classified, so it is an error and the caller fails closed.
func appendContractRefs(refs []string, value any) ([]string, error) {
	switch v := value.(type) {
	case map[string]any:
		for key, member := range v {
			if strings.EqualFold(key, "contract_ref") {
				text, ok := member.(string)
				if !ok {
					return nil, fmt.Errorf("%w: contract_ref is not a string", ErrCorrupt)
				}
				refs = append(refs, text)
				continue
			}
			var err error
			if refs, err = appendContractRefs(refs, member); err != nil {
				return nil, err
			}
		}
	case []any:
		for _, member := range v {
			var err error
			if refs, err = appendContractRefs(refs, member); err != nil {
				return nil, err
			}
		}
	}
	return refs, nil
}

// closureLocked walks links from root up to depth hops. Targets the book does
// not hold are returned as missing, never silently dropped.
func (b *Book) closureLocked(root string, depth int) (map[string]struct{}, []string, error) {
	if _, ok := b.records[root]; !ok {
		return nil, nil, fmt.Errorf("%w: bundle root %s", ErrNotFound, root)
	}
	selected := map[string]struct{}{root: {}}
	missing := map[string]struct{}{}
	frontier := []string{root}
	for range depth {
		var next []string
		for _, id := range frontier {
			for _, link := range b.records[id].Header.Links {
				if _, held := b.records[link.Target]; !held {
					missing[link.Target] = struct{}{}
					continue
				}
				if _, seen := selected[link.Target]; !seen {
					selected[link.Target] = struct{}{}
					next = append(next, link.Target)
				}
			}
		}
		frontier = next
	}
	out := make([]string, 0, len(missing))
	for id := range missing {
		out = append(out, id)
	}
	sort.Strings(out)
	return selected, out, nil
}

func (b *Book) anchorLocked(ctx context.Context, at *Checkpoint) (Checkpoint, error) {
	if at == nil {
		return b.checkpointLocked(ctx)
	}
	history, err := b.store.Checkpoints(ctx)
	if err != nil {
		return Checkpoint{}, err
	}
	for _, cp := range history {
		if cp.ID == at.ID && cp.LogID == at.LogID {
			return cp, nil
		}
	}
	return Checkpoint{}, fmt.Errorf("%w: checkpoint %s was not issued by this book", ErrNotFound, at.ID)
}

// strictDecode decodes raw into T only if re-encoding the result reproduces
// raw's canonical form exactly. decodeStrict refuses an unknown or
// differently cased member and a repeated one; the round trip also refuses
// a value the type would not reproduce (a number past its range, say), so
// the value is refused rather than read differently from other
// implementations.
func strictDecode[T any](raw json.RawMessage) (T, error) {
	var zero, out T
	if err := decodeStrict(raw, &out); err != nil {
		return zero, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	disclosed, err := decodeJSON(raw)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	want, err := canonical.JCS(disclosed)
	if err != nil {
		return zero, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	got, err := canonicalJSON(out)
	if err != nil || !bytes.Equal(got, want) {
		return zero, fmt.Errorf("%w: value does not re-encode to what was disclosed", ErrInvalid)
	}
	return out, nil
}

// strictHeader decodes a disclosed header strictly and validates it.
func strictHeader(raw json.RawMessage) (Header, error) {
	header, err := strictDecode[Header](raw)
	if err != nil {
		return Header{}, err
	}
	return header, validateHeader(header)
}

// PeerRecord is one record read from a verified bundle. Header is nil when
// the bundle withheld it; HeaderVerified is true only when the disclosed
// header hashes to the digest the record's capsule commits, or the capsule,
// verified, carries the header itself (RecordHeaderMember).
type PeerRecord struct {
	RecordID       string
	Seq            uint64
	Header         *Header
	HeaderVerified bool
	CapsuleOK      bool
	// TimeMarker is what the record's capsule says about its time
	// (TimeMarkerMember), whether or not the bundle shows the header. A
	// capsule without the member is not Known: its record may still be
	// placed or reproduced.
	TimeMarker TimeMarker
}

// VerifiedBundle is what a relying party learns from a bundle after the
// neutral Evidence Bundle verifier has checked it. AnchorAuthenticated means
// the checkpoint statement verifies under the key it names (AnchorKeyID);
// whether that key and log belong to the party the relying party expects is
// the relying party's check, against a key it obtained independently.
type VerifiedBundle struct {
	Digest string
	// Bytes are the bundle's octets as VerifyBundle was given them, so a
	// caller that relies on the bundle can hold it in full (a Close citing
	// a peer Close seals them as its held_bundle record).
	Bytes               []byte
	LogID               string
	Anchor              BundleCheckpoint
	AnchorAuthenticated bool
	AnchorKeyID         string
	// AnchorStatement is the anchor's signed checkpoint statement, when
	// AnchorAuthenticated.
	AnchorStatement []byte
	// Witnesses are the witness receipts the bundle carries
	// (checkpoint.witnesses), as given. Nothing here verifies them: a
	// requester checks them against the anchor under its own witness
	// directory (VerifyBundleAnswer does, through ResponderKeys.Witnesses).
	Witnesses []json.RawMessage
	// Witnessed is set by VerifyBundleAnswer when at least one carried
	// receipt verified under the requester's directory. Otherwise it adds
	// the finding "unwitnessed": the bundle verifies only against its
	// holder's own signatures.
	Witnessed     bool
	IntervalFirst uint64
	IntervalLast  uint64
	Records       []PeerRecord
	Payloads      map[string][]byte
	// Extensions are integrity-covered by the bundle digest but are the
	// producer's statements; nothing in them is independently verified.
	Extensions map[string]json.RawMessage
	Findings   []string
	// Claims is each of the three verifier claims' status ("pass",
	// "withheld", "unverified", ...). VerifyBundle refuses only "fail";
	// FullyVerified reports whether everything passed.
	Claims BundleClaims
}

// BundleClaims is the status of each Evidence Bundle verifier claim.
type BundleClaims struct {
	GraphClosure        string
	IntervalCoverage    string
	PerRecordMembership string
}

// FullyVerified returns nil only when all three claims passed and every
// record's capsule verified. VerifyBundle accepts a bundle whose claims are
// "withheld" or "unverified" (nothing in it is false); a caller that treats
// the bundle as proof of what it answers must also require this.
func (v VerifiedBundle) FullyVerified() error {
	for name, status := range map[string]string{
		"graph closure":         v.Claims.GraphClosure,
		"interval coverage":     v.Claims.IntervalCoverage,
		"per-record membership": v.Claims.PerRecordMembership,
	} {
		if status != "pass" {
			return fmt.Errorf("%w: bundle %s is %q, not pass", ErrInvalid, name, status)
		}
	}
	for _, record := range v.Records {
		if !record.CapsuleOK {
			return fmt.Errorf("%w: bundle record %s does not verify as a capsule", ErrInvalid, record.RecordID)
		}
	}
	return nil
}

// Covers reports whether the bundle proves seq is inside its authenticated interval.
func (v VerifiedBundle) Covers(seq uint64) bool {
	return v.AnchorAuthenticated && seq >= v.IntervalFirst && seq <= v.IntervalLast
}

// VerifyBundleAnswer checks an Evidence Bundle a holder disclosed to this
// requester (Book.Bundle) under the holder's pinned keys: the neutral bundle
// verifier must pass every claim, the anchor must be a checkpoint signed by
// keys.Checkpoint, and every witness receipt carried on it must verify
// against that checkpoint under the requester's own witness directory. A
// bundle that carries no receipt still verifies, with Witnessed false and
// the finding "unwitnessed". Unlike a reply's carried receipts, a bundle's
// must all verify: a bundle is checked on its own, with no open request
// whose outcome a forged receipt could foreclose. A
// bundle is never the canonical Artifact of an evidence request; this is the
// separate disclosure path (profile §6.6).
func VerifyBundleAnswer(data []byte, keys ResponderKeys) (VerifiedBundle, error) {
	if keys.Checkpoint == "" {
		return VerifiedBundle{}, fmt.Errorf("%w: a pinned checkpoint key is required", ErrInvalid)
	}
	verified, err := VerifyBundle(data)
	if err != nil {
		return verified, err
	}
	if err := verified.FullyVerified(); err != nil {
		return verified, err
	}
	if !verified.AnchorAuthenticated || verified.AnchorKeyID != keys.Checkpoint {
		return verified, fmt.Errorf("%w: bundle is not anchored to a checkpoint signed by the pinned key", ErrInvalid)
	}
	if err := verifyCarriedReceipts(verified.AnchorStatement, verified.Witnesses, keys.Witnesses); err != nil {
		return verified, err
	}
	if verified.Witnessed = len(verified.Witnesses) > 0; !verified.Witnessed {
		verified.Findings = append(verified.Findings, Unwitnessed)
	}
	return verified, nil
}

// VerifyBundle checks a bundle with the neutral AAC Evidence Bundle verifier
// and then reads the evidence-layer content out of what verified. It never
// trusts the producer's own verification member.
//
// Everything is read from the one decoded tree the verifier checked, by
// exact key, so the verifier and this reader can never see different
// members: a second copy of a member under a case-variant key ("Disclosures",
// "CHECKPOINT") is refused outright, and a member present only under a
// case-variant key is simply absent, exactly as the verifier sees it.
//
// The requester's limits apply before the bundle verifier runs: at most
// MaxBundleBytes, MaxBundleValues values, MaxReplyDepth deep, MaxReplyItems records and
// MaxReplyReceipts witness receipts. Over one is an error naming it.
func VerifyBundle(data []byte) (VerifiedBundle, error) {
	if len(data) > MaxBundleBytes {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: bundle bytes: %d over %d", ErrInvalid, len(data), MaxBundleBytes)
	}
	if jsonDepthOver(data, MaxReplyDepth) {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: bundle depth: over %d", ErrInvalid, MaxReplyDepth)
	}
	if jsonValuesOver(data, MaxBundleValues) {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: bundle values: over %d", ErrInvalid, MaxBundleValues)
	}
	decoded, err := decodeJSON(data)
	if err != nil {
		return VerifiedBundle{}, fmt.Errorf("%w: bundle JSON: %v", ErrInvalid, err)
	}
	tree := jsonNode{value: decoded}
	if !tree.isObject() {
		return VerifiedBundle{}, fmt.Errorf("%w: bundle is not a JSON object", ErrInvalid)
	}
	if err := rejectFoldedKeys(tree, "$"); err != nil {
		return VerifiedBundle{}, err
	}
	if n := len(tree.get("records").items()); n > MaxReplyItems {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: records: %d over %d", ErrInvalid, n, MaxReplyItems)
	}
	if n := len(tree.get("checkpoint").get("witnesses").items()); n > MaxReplyReceipts {
		return VerifiedBundle{}, fmt.Errorf("%w: limit: witness receipts: %d over %d", ErrInvalid, n, MaxReplyReceipts)
	}
	result := aacbundle.VerifyBundle(decoded)
	out := VerifiedBundle{
		Bytes:      bytes.Clone(data),
		Payloads:   make(map[string][]byte),
		Extensions: make(map[string]json.RawMessage),
		Claims: BundleClaims{
			GraphClosure:        result.GraphClosure.Status,
			IntervalCoverage:    result.IntervalCoverage.Status,
			PerRecordMembership: result.PerRecordMembership.Status,
		},
	}
	if result.BundleDigest != nil {
		out.Digest = *result.BundleDigest
	}
	for _, claim := range []aacbundle.ClaimResult{result.GraphClosure, result.IntervalCoverage, result.PerRecordMembership} {
		if claim.Status == "fail" {
			return out, fmt.Errorf("%w: bundle verification failed: %v", ErrInvalid, claim.Findings)
		}
		out.Findings = append(out.Findings, claim.Findings...)
	}
	certificate, checkpointMember := tree.get("completeness_certificate"), tree.get("checkpoint")
	if certificate.isObject() && checkpointMember.isObject() {
		out.LogID, _ = certificate.get("log_id").str()
		out.IntervalFirst, _ = certificate.get("first_seq").uint()
		out.IntervalLast, _ = certificate.get("last_seq").uint()
		// A checkpoint that states a log id states it as a non-empty
		// string; anything else there (a number, null, "") is refused rather
		// than read as stating none.
		logIDStated := checkpointMember.has("log_id")
		if logIDStated {
			var ok bool
			if out.Anchor.LogID, ok = checkpointMember.get("log_id").str(); !ok || out.Anchor.LogID == "" {
				return out, fmt.Errorf("%w: checkpoint log_id is not a non-empty string", ErrInvalid)
			}
		}
		out.Anchor.Root, _ = checkpointMember.get("root").str()
		out.Anchor.MMRSize, _ = checkpointMember.get("mmr_size").uint()
		out.Anchor.COSE, _ = checkpointMember.get("cose").str()
		out.AnchorAuthenticated = result.IntervalCoverage.Status == "pass" && !slices.Contains(result.IntervalCoverage.Findings, "checkpoint_unverified")
		if out.AnchorAuthenticated {
			statement, err := base64.RawURLEncoding.DecodeString(out.Anchor.COSE)
			if err != nil {
				return out, fmt.Errorf("%w: checkpoint statement: %v", ErrInvalid, err)
			}
			cp, err := checkpointFromStatement(statement)
			if err != nil {
				return out, err
			}
			if cp.Root != out.Anchor.Root || cp.TreeSize != out.Anchor.MMRSize || cp.LogID != out.LogID || logIDStated && out.Anchor.LogID != cp.LogID {
				return out, fmt.Errorf("%w: checkpoint statement does not name the verified interval", ErrInvalid)
			}
			out.AnchorKeyID = cp.KeyID
			out.AnchorStatement = statement
		}
		// A witnesses member, when present, is an array of receipts. Any other
		// value (a lone receipt object, a string, null) is malformed: read as
		// absent, it would let an answer's receipts go unchecked.
		if stated, present := checkpointMember.value.(map[string]any)["witnesses"]; present {
			if _, isArray := stated.([]any); !isArray {
				return out, fmt.Errorf("%w: checkpoint.witnesses is not an array", ErrInvalid)
			}
		}
		for _, entry := range checkpointMember.get("witnesses").items() {
			raw, err := entry.canonical()
			if err != nil {
				return out, fmt.Errorf("%w: witness receipt: %v", ErrInvalid, err)
			}
			out.Witnesses = append(out.Witnesses, raw)
		}
	}
	extensions := tree.get("extensions")
	for _, key := range extensions.keys() {
		if out.Extensions[key], err = extensions.get(key).canonical(); err != nil {
			return out, fmt.Errorf("%w: extension %s: %v", ErrInvalid, key, err)
		}
	}
	matched := make(map[string]bool)
	for _, d := range result.Disclosures {
		if d.Member == HeaderMember && d.Status == disclosure.Match {
			matched[d.CapsuleID] = true
		}
	}
	for _, record := range tree.get("records").items() {
		id, ok := record.get("capsule_id").str()
		if !ok {
			return out, fmt.Errorf("%w: bundle record has no capsule_id", ErrInvalid)
		}
		peer := PeerRecord{RecordID: id, CapsuleOK: result.CapsuleResults[id].OK}
		peer.Seq, _ = certificate.get("memberships").get(id).get("log_coordinates").get("seq").uint()
		if record.has(TimeMarkerMember) {
			if peer.TimeMarker, err = parseTimeMarker(record.get(TimeMarkerMember).value); err != nil {
				return out, fmt.Errorf("record %s: %w", id, err)
			}
		}
		if peer.TimeMarker.Known && record.has(RecordHeaderMember) && !record.get(RecordHeaderMember).present() {
			return out, fmt.Errorf("%w: record %s carries an empty %s beside its %s", ErrInvalid, id, RecordHeaderMember, TimeMarkerMember)
		}
		if header := record.get(RecordHeaderMember); header.present() {
			// capsule_id covers the member, so it is the record's header
			// exactly when the capsule verifies.
			raw, err := header.canonical()
			if err != nil {
				return out, fmt.Errorf("%w: carried header: %v", ErrInvalid, err)
			}
			parsed, err := strictHeader(raw)
			if err != nil && peer.TimeMarker.Known {
				return out, fmt.Errorf("%w: record %s shows a header that does not parse (%v) beside its %s", ErrInvalid, id, err, TimeMarkerMember)
			}
			if err == nil && peer.CapsuleOK {
				peer.Header, peer.HeaderVerified = &parsed, true
			}
		} else if header := tree.get("disclosures").get(id).get(HeaderMember); header.present() && matched[id] {
			raw, err := header.canonical()
			if err != nil {
				return out, fmt.Errorf("%w: disclosed header: %v", ErrInvalid, err)
			}
			parsed, err := strictHeader(raw)
			if err != nil && peer.TimeMarker.Known {
				return out, fmt.Errorf("%w: record %s discloses a header that does not parse (%v) beside its %s", ErrInvalid, id, err, TimeMarkerMember)
			}
			if err == nil {
				peer.Header, peer.HeaderVerified = &parsed, true
			}
		}
		if peer.Header != nil && peer.HeaderVerified && peer.TimeMarker.Known {
			if err := checkTimeMarkerHeader(peer.TimeMarker, *peer.Header); err != nil {
				return out, fmt.Errorf("%w: record %s: %v", ErrInvalid, id, err)
			}
		}
		out.Records = append(out.Records, peer)
	}
	payloads := extensions.get(ExtensionPayloads)
	for _, digest := range payloads.keys() {
		value, ok := payloads.get(digest).str()
		if !ok {
			return out, fmt.Errorf("%w: disclosed payload %s is not a string", ErrInvalid, digest)
		}
		data, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil || digestBytes(data) != digest {
			return out, fmt.Errorf("%w: disclosed payload does not hash to %s", ErrInvalid, digest)
		}
		out.Payloads[digest] = data
	}
	return out, nil
}

// boundMembersLocked maps each original of a caller-sealed record that is
// bound to its capsule's agent_input or agent_output digest to that member
// names, by the original's digest (input and output may be the same bytes).
func (b *Book) boundMembersLocked(ctx context.Context, recordID string) (map[string][]string, error) {
	held, err := b.originals.Get(ctx, recordID)
	if errors.Is(err, artifact.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := map[artifact.DigestField]string{artifact.PayloadDigest: "agent_input", artifact.AgentOutputDigest: "agent_output"}
	members := map[string][]string{}
	for _, a := range held.Artifacts {
		if name, ok := names[a.Binding]; ok && a.ContentSHA256 != "" {
			members[a.ContentSHA256] = append(members[a.ContentSHA256], name)
		}
	}
	return members, nil
}

// refuseBundleExport refuses a bundle carrying an ML-DSA record whose kid does
// not name the book's record identity: the bundle's producer needs the public
// key of every such record, and the book holds only its own. Whether the
// signature verifies is the producer's check.
func (b *Book) refuseBundleExport(ctx context.Context, carried []string) error {
	for _, id := range carried {
		stored, err := b.storedLocked(ctx, id)
		if err != nil {
			return err
		}
		alg, kid, err := envelopeHeader(stored.Envelope)
		// An envelope that does not parse is not this rule's to judge.
		if err != nil || (alg != emit.AlgorithmMLDSA65 && alg != emit.AlgorithmMLDSA87) {
			continue
		}
		if !b.namesRecordKey(kid) {
			return fmt.Errorf("%w: record %s is signed by an ML-DSA key other than the book's record identity, so it cannot be exported in an Evidence Bundle", ErrUnsupported, id)
		}
	}
	return nil
}

// namesRecordKey reports whether kid is a thumbprint of the record identity's
// public key: SHA-256, or SHA-384 under CNSA 2.0.
func (b *Book) namesRecordKey(kid []byte) bool {
	for _, key := range b.candidateKeys() {
		if bytes.Equal(kid, cosekey.Thumbprint(key, crypto.SHA256)) || bytes.Equal(kid, cosekey.Thumbprint(key, crypto.SHA384)) {
			return true
		}
	}
	return false
}

// candidateKeys are the public keys the bundle producer needs to check the
// book's ML-DSA records.
func (b *Book) candidateKeys() []cosekey.Key {
	if b.recordIdentity == nil {
		return nil
	}
	return []cosekey.Key{{Kty: cosekey.KtyAKP, Alg: int64(b.recordIdentity.Algorithm()), Pub: b.recordIdentity.PublicKey()}}
}

// recordIDsLocked is the ids of the book's first n records.
func (b *Book) recordIDsLocked(n uint64) []string {
	ids := make([]string, 0, n)
	for _, r := range b.log[:n] {
		ids = append(ids, r.RecordID)
	}
	return ids
}
