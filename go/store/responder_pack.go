// SPDX-License-Identifier: Apache-2.0

package store

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// What a host's disclosure-pack/0 member (ResponderPolicy.Pack) is held to,
// and the budgets the responder counts under it (profile §3, §4).

// maxHostRequestBytes bounds a member's max_request_bytes, so that MCP's and
// A2A's message bound, twice it and a margin, fits an int everywhere.
const maxHostRequestBytes = 256 << 20

// checkHostPack refuses a member this responder could not enforce as written:
// the signer's refusals, a derivation it cannot compute and a private class
// it does not know.
func checkHostPack(p DisclosurePack) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.MaxRequestBytes > maxHostRequestBytes {
		return fmt.Errorf("%w: disclosure pack: max_request_bytes %d is over the %d this responder can hold to", ErrInvalid, p.MaxRequestBytes, maxHostRequestBytes)
	}
	// A member lists only what its book answers (§3). This responder computes
	// no standard_history/5 and executes no definition a digest names.
	var cannot []string
	for _, tier := range []PackTier{p.Tiers.Stranger, p.Tiers.Identified, p.Tiers.Counterparty} {
		for _, a := range tier.Answers {
			if (isDigest(a) || a == answerStandardHistoryCard) && !slices.Contains(cannot, a) {
				cannot = append(cannot, a)
			}
		}
	}
	if len(cannot) > 0 {
		return fmt.Errorf("%w: disclosure pack lists what this responder cannot compute: %s", ErrInvalid, strings.Join(cannot, ", "))
	}
	// With no digest left to resolve, what remains of Adoptable is judged
	// rows and under_contract.
	if err := p.Adoptable(nil); err != nil {
		return err
	}
	for _, class := range p.Private {
		if !slices.Contains(baselinePrivate, class) && !slices.Contains(personPrivate, class) {
			return fmt.Errorf("%w: disclosure pack names the private class %q, which this responder cannot enforce", ErrInvalid, class)
		}
	}
	for _, tier := range []PackTier{p.Tiers.Stranger, p.Tiers.Identified, p.Tiers.Counterparty} {
		if tier.Budget != nil && tier.Budget.Asks != nil {
			if _, err := budgetPeriod(tier.Budget.Per); err != nil {
				return err
			}
		}
	}
	return nil
}

// clonePack copies a member, so a host that changes its own value after Open
// does not change what the book answers.
func clonePack(p *DisclosurePack) (*DisclosurePack, error) {
	if p == nil {
		return nil, nil
	}
	body, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("%w: disclosure pack: %v", ErrInvalid, err)
	}
	out, err := ParseDisclosurePack(body)
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// maxRequestBytes is the one request size limit, which Respond, MCP and A2A
// apply: the host member's when one is given.
func (p ResponderPolicy) maxRequestBytes() int {
	if p.Pack != nil {
		return int(p.Pack.MaxRequestBytes) // checkHostPack bounds it
	}
	if p.MaxRequestBytes == 0 {
		return DefaultMaxRequestBytes
	}
	return p.MaxRequestBytes
}

var budgetPeriodForm = regexp.MustCompile(`^P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$`)

// budgetPeriod is a budget's `per`: an ISO 8601 duration in days, hours,
// minutes and seconds. One too long for a time.Duration is the longest one.
func budgetPeriod(per string) (time.Duration, error) {
	m := budgetPeriodForm.FindStringSubmatch(per)
	if m == nil {
		return 0, fmt.Errorf("%w: budget period %q is not a duration in days, hours, minutes or seconds", ErrInvalid, per)
	}
	var total time.Duration
	for i, unit := range []time.Duration{24 * time.Hour, time.Hour, time.Minute, time.Second} {
		if m[i+1] == "" {
			continue
		}
		n, err := strconv.ParseInt(m[i+1], 10, 64)
		if err != nil || n > int64((math.MaxInt64-total)/unit) {
			return math.MaxInt64, nil
		}
		total += time.Duration(n) * unit
	}
	if total == 0 {
		return 0, fmt.Errorf("%w: budget period %q is zero", ErrInvalid, per)
	}
	return total, nil
}

// askBudgets counts the asks admitted under a host member's budgets, per
// authenticated requester; every unsigned asker shares the "" bucket. A shelf's
// books share one, so a window roll resets nothing. It lives in memory.
type askBudgets struct {
	mu    sync.Mutex
	asked map[string][]time.Time
}

// admit counts one ask of requester, in tier of member p, and reports whether
// it is within that tier's budget. An ask is counted even in a tier with no
// limit, since the requester may move to one that has: a budget is of asks in
// its period, whatever tier made them. An ask refused at the limit is not
// counted. refund takes the count back, for an answer that was never recorded.
func (c *askBudgets) admit(p DisclosurePack, tier, requester string, now time.Time) (refund func(), ok bool) {
	// The tiers this requester can be in: strangers stay strangers, and a
	// signed requester moves between the other two.
	tiers := []string{RelationshipIdentified, RelationshipCounterparty}
	if requester == "" {
		tiers = []string{RelationshipStranger}
	}
	var keep time.Duration
	for _, t := range tiers {
		if b := p.budget(t); b != nil && b.Asks != nil {
			// checkHostPack read every finite budget's period.
			if d, err := budgetPeriod(b.Per); err == nil {
				keep = max(keep, d)
			}
		}
	}
	if keep == 0 {
		return func() {}, true
	}
	budget := p.budget(tier)
	var per time.Duration
	if budget != nil && budget.Asks != nil {
		d, err := budgetPeriod(budget.Per)
		if err != nil {
			return func() {}, false
		}
		per = d
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.asked == nil {
		c.asked = map[string][]time.Time{}
	}
	// The times are kept sorted, so the expired ones lead.
	kept := c.asked[requester]
	for len(kept) > 0 && now.Sub(kept[0]) >= keep {
		kept = kept[1:]
	}
	c.asked[requester] = kept
	if per != 0 {
		var within int64
		for i := len(kept) - 1; i >= 0 && now.Sub(kept[i]) < per; i-- {
			within++
		}
		if within >= *budget.Asks {
			return func() {}, false
		}
	}
	// Each ask read the clock before taking this lock, so a later one may
	// already be here.
	at, _ := slices.BinarySearchFunc(kept, now, time.Time.Compare)
	c.asked[requester] = slices.Insert(kept, at, now)
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if i := slices.IndexFunc(c.asked[requester], now.Equal); i >= 0 {
			c.asked[requester] = slices.Delete(c.asked[requester], i, i+1)
		}
	}, true
}

// packDoctor rewrites the doctor findings that describe what is answered, so
// they say what the host's member answers rather than what the sharing
// switches would.
func packDoctor(p DisclosurePack, findings []DoctorFinding, isCLL, standard bool) error {
	digest, err := p.Digest()
	if err != nil {
		return err
	}
	list := func(t PackTier) string {
		if len(t.Answers) == 0 {
			return "nothing"
		}
		out := strings.Join(t.Answers, ", ")
		if b := t.Budget; b != nil && b.Asks != nil {
			out += fmt.Sprintf(" (at most %d asks per %s)", *b.Asks, b.Per)
		}
		return out
	}
	tiers := fmt.Sprintf("a stranger: %s; a signed asker also: %s; a counterparty also: %s",
		list(p.Tiers.Stranger), list(p.Tiers.Identified), list(p.Tiers.Counterparty))
	card := ""
	if standard {
		card = "; whatever the tier, a signed asker is answered standard_history/1"
	}
	sharing := DoctorStateOff
	if len(p.Tiers.Counterparty.Answers) > 0 {
		sharing = DoctorStateOn
	}
	for i := range findings {
		f := &findings[i]
		switch f.Check {
		case DoctorSharing:
			f.State = sharing
			f.Detail = fmt.Sprintf("the host's disclosure pack (policy digest %s) decides what is answered, not the sharing switches: %s; max_request_bytes %d", digest, tiers, p.MaxRequestBytes)
		case DoctorUnsupported:
			f.Detail = "only what the disclosure pack lists is answered" + card + "; no registered derivation is served"
		case DoctorStrangerView:
			if isCLL {
				f.Detail = "the disclosure pack answers a stranger: " + list(p.Tiers.Stranger)
			}
		case DoctorIdentifiedView:
			if isCLL {
				f.Detail = fmt.Sprintf("what a stranger receives, and under the disclosure pack: %s%s", list(p.Tiers.Identified), card)
			}
		}
	}
	return nil
}
