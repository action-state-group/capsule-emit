// SPDX-License-Identifier: Apache-2.0

package store

import (
	"bytes"
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A carriage lists standard_history/1 exactly when it answers it: its own
// switch, overridden by the policy the book holds, before and after that
// policy changes (capsule-evidence#824).
func TestCarriageManifestFollowsThePolicyInForce(t *testing.T) {
	off := DefaultSharePolicy()
	off.StandardHistory = "off"
	for name, c := range map[string]struct {
		carriage SharePolicy
		held     string // "" holds no policy
		listed   bool
	}{
		"carriage on":           {DefaultSharePolicy(), "", true},
		"carriage off":          {off, "", false},
		"carriage off, held on": {off, "on", true},
		"carriage on, held off": {DefaultSharePolicy(), "off", false},
	} {
		t.Run(name, func(t *testing.T) {
			book := standardHistoryBook(t, &StandardHistorySource{HolderKind: "person", Inputs: dealsOf(nil)}, nil)
			// Built before the policy is held: the manifest must follow it.
			mcp, a2a := mcpServer(t, book, c.carriage), a2aServer(t, book, c.carriage)
			if c.held != "" {
				holdStandardHistory(t, book, c.held)
			}
			served := mcpCall(t, mcp, "tools/call", map[string]any{"name": MCPToolManifest, "arguments": map[string]any{}, "_meta": mcpMeta}, "")
			content := served["result"].(map[string]any)["structuredContent"].(map[string]any)
			assert.Equal(t, c.listed, containsAny(content["derivations"].([]any), DerivationStandardHistory), "MCP manifest")
			assert.Equal(t, c.listed, bytes.Contains(a2a.AgentCard(), []byte(DerivationStandardHistory)), "A2A card")

			ask := jsonRequest(t, EvidenceRequest{Subject: Subject{Kind: SubjectFullHistory}, Derivation: DerivationStandardHistory, Coverage: Coverage{ExpectedPin: anchorPin(t, book)}})
			assert.Equal(t, c.listed, mcpReply(t, mcp, ask, "carol").Envelope != nil, "what MCP answers")
			assert.Equal(t, c.listed, a2aReply(t, a2a, ask, "carol").Envelope != nil, "what A2A answers")
		})
	}
}

// Discovery runs beside a policy change (meaningful under -race).
func TestCarriageManifestWhileThePolicyChanges(t *testing.T) {
	book := standardHistoryBook(t, &StandardHistorySource{HolderKind: "person", Inputs: dealsOf(nil)}, nil)
	a2a := a2aServer(t, book, DefaultSharePolicy())
	var done sync.WaitGroup
	for range 4 {
		done.Add(1)
		go func() {
			defer done.Done()
			for range 20 {
				assert.NotEmpty(t, a2a.AgentCard())
			}
		}()
	}
	holdStandardHistory(t, book, "off")
	done.Wait()
	assert.NotContains(t, string(a2a.AgentCard()), DerivationStandardHistory)
}

func containsAny(list []any, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// holdStandardHistory has the book hold a disclosure policy with the
// standard history switch at value.
func holdStandardHistory(t *testing.T, book *Book, value string) {
	t.Helper()
	ctx := context.Background()
	p, _, err := book.AdoptPolicy(ctx, "person")
	require.NoError(t, err)
	if value != "on" {
		_, _, err = book.ApplyPolicyChange(ctx, changeOf(t, p, map[string]any{FieldStandardHistory: value}))
		require.NoError(t, err)
	}
}
