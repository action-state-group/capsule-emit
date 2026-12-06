// SPDX-License-Identifier: Apache-2.0

package evidencebook

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"

	"github.com/action-state-group/checkpointed-local-log/go/mmr"
)

// HostChainKind is the kind string of a host chain (HLW §3).
const HostChainKind = "host-log-witness/v1"

// HostChain is the chain from a holder's shelf checkpoint to a host
// checkpoint (agent-action-capsule's spec/host-log-witness-v0.md, cited as
// HLW, §3). It rides in a WitnessReceipt: the receipt is the witness's over
// the host checkpoint (HLW's parent.witnesses), and the chain says how the
// holder's checkpoint is inside it. The covered checkpoint is the statement a
// receipt is checked against.
type HostChain struct {
	Kind     string   `json:"kind"`
	LogID    string   `json:"log_id"`
	Size     uint64   `json:"size"`
	Salt     string   `json:"salt"`
	Index    uint64   `json:"index"`
	Path     []string `json:"path"`
	TickSalt string   `json:"tick_salt"`
	// Head is present when the member's head at the tick is a later shelf
	// checkpoint than the covered one (HLW §3).
	Head   *HostChainHead  `json:"head,omitempty"`
	Parent HostChainParent `json:"parent"`
}

// HostChainHead is the member's head at the tick and the proof that it
// extends the covered checkpoint.
type HostChainHead struct {
	Checkpoint       HostChainCOSE   `json:"checkpoint"`
	ConsistencyProof json.RawMessage `json:"consistency_proof"`
}

// HostChainCOSE is a CLL COSE checkpoint, unpadded base64url.
type HostChainCOSE struct {
	COSE string `json:"cose"`
}

// HostChainParent is the host checkpoint and the tick's entry under it.
type HostChainParent struct {
	LogID          string          `json:"log_id"`
	Checkpoint     HostChainCOSE   `json:"checkpoint"`
	EntryIndex     uint64          `json:"entry_index"`
	InclusionProof json.RawMessage `json:"inclusion_proof"`
}

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// HostChainFinding names why a host chain is invalid (HLW §4.1).
type HostChainFinding string

// The findings of HLW §4.1, in the order the checks run.
const (
	hostMalformed      HostChainFinding = "host_chain_malformed"
	hostHeadSignature  HostChainFinding = "host_chain_head_signature_invalid"
	hostHeadNotThisLog HostChainFinding = "host_chain_head_not_this_log"
	hostHeadNotExtend  HostChainFinding = "host_chain_head_not_an_extension"
	hostLeafNotThisCP  HostChainFinding = "host_chain_leaf_does_not_name_this_checkpoint"
	hostPathMalformed  HostChainFinding = "host_chain_path_malformed"
	hostSlotMismatch   HostChainFinding = "host_chain_slot_mismatch"
	hostParentInvalid  HostChainFinding = "host_chain_parent_checkpoint_invalid"
	hostParentLogID    HostChainFinding = "host_chain_parent_log_id_mismatch"
	hostEntryNotInTree HostChainFinding = "host_chain_entry_not_included"
)

func decodeStatement(cose string) ([]byte, Checkpoint, error) {
	raw, err := base64.RawURLEncoding.DecodeString(cose)
	if err != nil || len(raw) == 0 {
		return nil, Checkpoint{}, fmt.Errorf("not unpadded base64url")
	}
	cp, err := checkpointFromStatement(raw)
	return raw, cp, err
}

// verifyHostChain runs HLW §4.1's checks 1 to 8 for chain over the covered
// checkpoint statement. It returns the host checkpoint's statement and, when
// a check fails, its finding and reason. It does not check the witness's
// receipt over the host checkpoint: the caller does.
func verifyHostChain(covered Checkpoint, chain *HostChain) (host []byte, finding HostChainFinding, reason string) {
	fail := func(f HostChainFinding, format string, args ...any) ([]byte, HostChainFinding, string) {
		return nil, f, fmt.Sprintf(format, args...)
	}
	if chain == nil || chain.Kind != HostChainKind {
		return fail(hostMalformed, "not a host-log-witness/v1 chain")
	}
	leafCP := covered
	var leafStatement = covered.Statement
	if chain.Head != nil {
		raw, head, err := decodeStatement(chain.Head.Checkpoint.COSE)
		if err != nil {
			return fail(hostHeadSignature, "the head: %v", err)
		}
		if head.KeyID != covered.KeyID || head.LogID != covered.LogID || head.TreeSize <= covered.TreeSize {
			return fail(hostHeadNotThisLog, "the head is not a later checkpoint of the covered checkpoint's log and key")
		}
		if err := verifyCLLConsistency(covered, head, ConsistencyEvidence{Kind: "cll-mmr-consistency", Proof: chain.Head.ConsistencyProof}); err != nil {
			return fail(hostHeadNotExtend, "%v", err)
		}
		leafCP, leafStatement = head, raw
	}
	if chain.LogID != leafCP.LogID || chain.Size != leafCP.TreeSize {
		return fail(hostLeafNotThisCP, "the leaf names %s at %d, the checkpoint %s at %d", chain.LogID, chain.Size, leafCP.LogID, leafCP.TreeSize)
	}
	if len(chain.Path) != HostDepth || !hexDigest.MatchString(chain.TickSalt) {
		return fail(hostPathMalformed, "the path holds %d hashes or the tick salt is not 64 hex digits", len(chain.Path))
	}
	path := make([][]byte, HostDepth)
	for i, p := range chain.Path {
		if !hexDigest.MatchString(p) {
			return fail(hostPathMalformed, "path[%d] is not 64 lowercase hex digits", i)
		}
		path[i], _ = hex.DecodeString(p)
	}
	tickSalt, _ := hex.DecodeString(chain.TickSalt)
	if chain.Salt == "" || chain.Index != hostSlot(tickSalt, leafCP.KeyID, leafCP.LogID) {
		return fail(hostSlotMismatch, "the leaf is not at the member's slot for this tick salt")
	}
	hostRaw, hostCP, err := decodeStatement(chain.Parent.Checkpoint.COSE)
	if err != nil {
		return fail(hostParentInvalid, "the host checkpoint: %v", err)
	}
	if chain.Parent.LogID != hostCP.LogID {
		return fail(hostParentLogID, "parent.log_id %s is not the host checkpoint's %s", chain.Parent.LogID, hostCP.LogID)
	}
	sum := sha256.Sum256(leafStatement)
	leaf, err := cadenceLeaf(leafCP.LogID, leafCP.TreeSize, hex.EncodeToString(sum[:]), chain.Salt)
	if err != nil {
		return fail(hostMalformed, "%v", err)
	}
	value := hostTickValue(tickSalt, cadenceFold(leaf, chain.Index, path))
	if !verifyInclusionJSON(hostCP, chain.Parent.EntryIndex, value, chain.Parent.InclusionProof) {
		return fail(hostEntryNotInTree, "the tick's entry is not included under the host checkpoint")
	}
	return hostRaw, "", ""
}

// verifyInclusionJSON checks a CLL MMR inclusion proof of value at the
// zero-based leaf index under cp.
func verifyInclusionJSON(cp Checkpoint, index uint64, value []byte, proof json.RawMessage) bool {
	var wire MMRInclusion
	if json.Unmarshal(proof, &wire) != nil || wire.Size != cp.TreeSize || wire.LeafIndex != index {
		return false
	}
	decode := func(values []string) ([][]byte, bool) {
		out := make([][]byte, len(values))
		for i, v := range values {
			b, err := decodeRecordID(v)
			if err != nil {
				return nil, false
			}
			out[i] = b
		}
		return out, true
	}
	w, ok1 := decode(wire.Witness)
	l, ok2 := decode(wire.PeaksLeft)
	r, ok3 := decode(wire.PeaksRight)
	root, err := decodeRecordID(cp.Root)
	if !ok1 || !ok2 || !ok3 || err != nil {
		return false
	}
	return mmr.VerifyInclusion(root, cp.TreeSize, index, value, mmr.InclusionProof{V: wire.V, Kind: wire.Kind, Size: wire.Size, LeafIndex: wire.LeafIndex, Witness: w, PeaksLeft: l, PeaksRight: r})
}

// UnmarshalJSON reads a host chain strictly (HLW §3): exactly the declared
// members, every required one present and not null, so a chain with a member
// left out or added is refused rather than read with a zero value.
func (c *HostChain) UnmarshalJSON(data []byte) error {
	type chainCOSE struct {
		COSE *string `json:"cose"`
	}
	var aux struct {
		Kind     *string   `json:"kind"`
		LogID    *string   `json:"log_id"`
		Size     *uint64   `json:"size"`
		Salt     *string   `json:"salt"`
		Index    *uint64   `json:"index"`
		Path     *[]string `json:"path"`
		TickSalt *string   `json:"tick_salt"`
		Head     *struct {
			Checkpoint       *chainCOSE       `json:"checkpoint"`
			ConsistencyProof *json.RawMessage `json:"consistency_proof"`
		} `json:"head"`
		Parent *struct {
			LogID          *string          `json:"log_id"`
			Checkpoint     *chainCOSE       `json:"checkpoint"`
			EntryIndex     *uint64          `json:"entry_index"`
			InclusionProof *json.RawMessage `json:"inclusion_proof"`
		} `json:"parent"`
	}
	// Member names are exact (the decoder below matches them without case),
	// and an optional object is absent or an object, never null.
	if err := exactMembers(data, map[string][]string{
		"":     {"kind", "log_id", "size", "salt", "index", "path", "tick_salt", "head", "parent"},
		"head": {"checkpoint", "consistency_proof"}, "parent": {"log_id", "checkpoint", "entry_index", "inclusion_proof"},
	}); err != nil {
		return fmt.Errorf("%w: host chain: %v", ErrInvalid, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&aux); err != nil {
		return fmt.Errorf("%w: host chain: %v", ErrInvalid, err)
	}
	bad := aux.Kind == nil || aux.LogID == nil || aux.Size == nil || aux.Salt == nil || aux.Index == nil || aux.Path == nil || aux.TickSalt == nil || aux.Parent == nil ||
		aux.Parent.LogID == nil || aux.Parent.Checkpoint == nil || aux.Parent.Checkpoint.COSE == nil || aux.Parent.EntryIndex == nil || aux.Parent.InclusionProof == nil
	if aux.Head != nil && (aux.Head.Checkpoint == nil || aux.Head.Checkpoint.COSE == nil || aux.Head.ConsistencyProof == nil) {
		bad = true
	}
	if bad {
		return fmt.Errorf("%w: host chain: a required member is missing or null", ErrInvalid)
	}
	*c = HostChain{Kind: *aux.Kind, LogID: *aux.LogID, Size: *aux.Size, Salt: *aux.Salt, Index: *aux.Index, Path: *aux.Path, TickSalt: *aux.TickSalt,
		Parent: HostChainParent{LogID: *aux.Parent.LogID, Checkpoint: HostChainCOSE{COSE: *aux.Parent.Checkpoint.COSE}, EntryIndex: *aux.Parent.EntryIndex, InclusionProof: *aux.Parent.InclusionProof}}
	if aux.Head != nil {
		c.Head = &HostChainHead{Checkpoint: HostChainCOSE{COSE: *aux.Head.Checkpoint.COSE}, ConsistencyProof: *aux.Head.ConsistencyProof}
	}
	return nil
}

// exactMembers checks that data is an object whose member names are among
// allowed[""] exactly, that "head" is not null, and that each nested object
// named in allowed (and its "checkpoint") has exact names too.
func exactMembers(data []byte, allowed map[string][]string) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return err
	}
	check := func(obj map[string]json.RawMessage, names []string, where string) error {
		for k := range obj {
			if !slices.Contains(names, k) {
				return fmt.Errorf("%s: unknown member %q", where, k)
			}
		}
		return nil
	}
	if err := check(top, allowed[""], "chain"); err != nil {
		return err
	}
	for _, name := range []string{"head", "parent"} {
		raw, ok := top[name]
		if !ok {
			continue
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
			return fmt.Errorf("%s is not an object", name)
		}
		if err := check(obj, allowed[name], name); err != nil {
			return err
		}
		if cp, ok := obj["checkpoint"]; ok {
			var c map[string]json.RawMessage
			if err := json.Unmarshal(cp, &c); err != nil || c == nil {
				return fmt.Errorf("%s.checkpoint is not an object", name)
			}
			if err := check(c, []string{"cose"}, name+".checkpoint"); err != nil {
				return err
			}
		}
	}
	return nil
}
