// SPDX-License-Identifier: Apache-2.0

package evidencebook

import (
	"errors"
	"strings"
	"testing"
)

// A peer bundle is held whole in one record, which holds at most 8 MiB, so a
// bundle a reader can verify but the store could not hold is refused naming
// the limit (evidencebook#1224).
func TestAPeerBundleOverTheRecordLimitCannotBeHeld(t *testing.T) {
	_, err := heldPeerBundle(VerifiedBundle{Bytes: make([]byte, MaxReplyBytes+1)})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "limit: held bundle bytes") {
		t.Fatalf("got %v, want the held bundle limit named", err)
	}
}
