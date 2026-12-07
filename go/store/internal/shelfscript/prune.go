// SPDX-License-Identifier: Apache-2.0

package shelfscript

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	evidencebook "github.com/action-state-group/capsule-emit/go/store"
)

// PruningInEffect opens the scripted shelf in dir as Go does and reports what
// Shelf.PruningInEffect says of it (evidencebook#1356, #1359: the interlock's
// check that a shelf another language continued is still pruned), then
// releases it.
func PruningInEffect(ctx context.Context, dir string) (bool, error) {
	e, err := open(ctx, filepath.Join(dir, FileName), "evidencebook shelf vectors/prune", Start)
	if err != nil {
		return false, err
	}
	in, err := e.shelf.PruningInEffect(ctx)
	if err == nil {
		err = e.checkChains(ctx)
	}
	return in, errors.Join(err, e.release())
}

// checkChains builds the cadence chain of every statement copy a tick still
// holds, for the shelf's own logs (an imported legacy log's checkpoints belong
// to another cadence log and have no chain here): pruning must leave every
// proof the file had.
func (e *env) checkChains(ctx context.Context) error {
	last, ok, err := e.cadence.Last(ctx)
	if err != nil || !ok {
		return err
	}
	for n := uint64(1); n <= last.N; n++ {
		tick, err := e.cadence.Get(ctx, n)
		if err != nil {
			return err
		}
		for id, leaf := range tick.Leaves.Deals {
			if leaf.Statement == "" || strings.HasPrefix(id, "legacy/") {
				continue
			}
			statement, err := base64.RawURLEncoding.DecodeString(leaf.Statement)
			if err != nil {
				return err
			}
			if _, err := e.cadence.Chain(ctx, statement); err != nil && !errors.Is(err, evidencebook.ErrNotFound) {
				return fmt.Errorf("chain of %d %s: %w", n, id, err)
			}
		}
	}
	return nil
}
