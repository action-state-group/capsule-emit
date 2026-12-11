// SPDX-License-Identifier: Apache-2.0

package store

import (
	"fmt"
	"slices"

	"github.com/action-state-group/agent-action-capsule/go/evidencerequest"
)

// Binding tokens a manifest may list (profile §4, §11.4.2).
const (
	BindingStream = "evidence-request/1"
	BindingHTTP   = "http"
	BindingA2A    = "a2a"
	BindingMCP    = "mcp"
)

// ManifestOptions is what the host states about how it carries the
// exchange. The book knows its own profile, drafts, subject forms,
// derivations and refusal policy; it does not know its carriers.
type ManifestOptions struct {
	// Bindings are the binding tokens the host answers this exchange over.
	Bindings []string
	// Retention is a URI where the responder's retention commitments can be
	// fetched, or empty. It must not be an enumerable index open to
	// unauthenticated callers (profile §11.4.3).
	Retention string
}

// Manifest returns the responder's manifest (ER §10, profile §11.4.2): a
// JSON object, in JCS, whose every value is a text string or a sorted array
// of text strings. It says what can be asked, never what exists: it carries
// no count, digest, anchor, time, principal, counterparty or history card
// (profile §11.4.3), and it is the same for every caller. The book's
// discovery index (Discover) is never part of it. With a host member
// (ResponderPolicy.Pack), the history cards listed are those the member
// answers. standard_history/1 is listed only when the book serves it and the
// disclosure policy it holds, if any, does not switch it off. The MCP and
// A2A carriages also apply their own SharePolicy, which a held policy
// overrides, as in Respond.
func (b *Book) Manifest(opts ManifestOptions) ([]byte, error) {
	standard, err := b.listsStandardHistory(SharePolicy{})
	if err != nil {
		return nil, err
	}
	return b.manifest(opts, standard)
}

// listsStandardHistory reports whether Respond, called with share, serves
// standard_history/1 now: the policy the book holds overrides share.
func (b *Book) listsStandardHistory(share SharePolicy) (bool, error) {
	if b.standardHistory == nil {
		return false, nil
	}
	b.mu.Lock()
	log := b.logLocked()
	b.mu.Unlock()
	held, ok, err := policyInForce(log)
	if err != nil {
		return false, err
	}
	if ok {
		share = held.overlay(share)
	}
	return share.servesStandardHistory(b.standardHistory), nil
}

// carriageManifest is the manifest a carriage that answers with share serves
// now.
func (b *Book) carriageManifest(opts ManifestOptions, share SharePolicy) ([]byte, error) {
	standard, err := b.listsStandardHistory(share)
	if err != nil {
		return nil, err
	}
	return b.manifest(opts, standard)
}

// manifest encodes Manifest, listing standard_history/1 when standard.
func (b *Book) manifest(opts ManifestOptions, standard bool) ([]byte, error) {
	bindings := slices.Clone(opts.Bindings)
	slices.Sort(bindings)
	bindings = slices.Compact(bindings)
	if len(bindings) == 0 {
		return nil, fmt.Errorf("%w: a manifest lists at least one binding", ErrInvalid)
	}
	for _, binding := range bindings {
		if !slices.Contains([]string{BindingStream, BindingHTTP, BindingA2A, BindingMCP}, binding) {
			return nil, fmt.Errorf("%w: %q is not a binding token", ErrInvalid, binding)
		}
	}
	// The manifest lists the six forms of the profile it pins (-02, §11.4.2: a
	// responder MUST NOT list a token beyond its profiles'), not -03's
	// checkpoint_range, and it lists checkpoints whatever the log's size:
	// dropping it past the answer cap would make the manifest vary with the
	// log (profile §11.4.3).
	forms := make([]any, len(SubjectForms))
	for i, form := range SubjectForms {
		forms[i] = string(form)
	}
	listed := make([]any, len(bindings))
	for i, binding := range bindings {
		listed[i] = binding
	}
	policy := b.responder.RefusalPolicy
	if policy == "" {
		policy = RefusalPolicyUniform
	}
	// A registered derivation is never listed: one names its recipient.
	// standard_history/1 is a registered token, the same for everyone.
	derivations := []any{DerivationHistoryCard, DerivationHistoryCard2}
	if pack := b.responder.Pack; pack != nil {
		// Only the cards some tier of the host's member lists. This comes
		// from the member, never from what the log holds, so it is the same
		// for every caller.
		derivations = []any{}
		for _, card := range []string{DerivationHistoryCard, DerivationHistoryCard2} {
			if pack.answers(RelationshipCounterparty, card) {
				derivations = append(derivations, card)
			}
		}
	}
	if standard {
		derivations = append(derivations, DerivationStandardHistory)
	}
	manifest := map[string]any{
		"profiles":       []any{ProfileID, ProfileIDv1},
		"drafts":         []any{RequestDraft, RequestDraft01, RequestDraft02, RequestDraft03},
		"subject_forms":  forms,
		"derivations":    derivations,
		"bindings":       listed,
		"refusal_policy": policy,
	}
	if opts.Retention != "" {
		manifest["retention"] = opts.Retention
	}
	return evidencerequest.EncodeJCS(manifest)
}
