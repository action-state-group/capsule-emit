// SPDX-License-Identifier: Apache-2.0

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The vectors in testdata/disclosure-pack are byte-for-byte copies of
// evidencebook's at 8df0056345f36091d70b38042caab614db6911f6.
func readPackVector(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "disclosure-pack", name))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(data, into))
}

type knownDefinition struct {
	Digest     string `json:"digest"`
	Definition string `json:"definition"`
}

func knownDefinitionDigests(t *testing.T) []string {
	t.Helper()
	var cases struct {
		Known []knownDefinition `json:"known_definitions"`
	}
	readPackVector(t, "check-cases.json", &cases)
	var digests []string
	for _, d := range cases.Known {
		digests = append(digests, d.Digest)
	}
	return digests
}

func TestDisclosurePackMembers(t *testing.T) {
	var members struct {
		Valid []struct {
			Name      string          `json:"name"`
			Adoptable bool            `json:"adoptable"`
			Member    json.RawMessage `json:"member"`
		} `json:"valid"`
		Refused []struct {
			Name   string          `json:"name"`
			Member json.RawMessage `json:"member"`
		} `json:"refused"`
	}
	readPackVector(t, "members.json", &members)
	require.NotEmpty(t, members.Valid)
	require.NotEmpty(t, members.Refused)
	known := knownDefinitionDigests(t)
	for _, c := range members.Valid {
		t.Run("valid/"+c.Name, func(t *testing.T) {
			p, err := ParseDisclosurePack(c.Member)
			require.NoError(t, err)
			require.NoError(t, p.Validate())
			digest, err := p.Digest()
			require.NoError(t, err)
			want, err := canonicalJSON(c.Member)
			require.NoError(t, err)
			assert.Equal(t, digestBytes(want), digest, "the struct keeps every member it read")
			if c.Adoptable {
				assert.NoError(t, p.Adoptable(known))
			} else {
				assert.ErrorIs(t, p.Adoptable(known), ErrInvalid)
			}
		})
	}
	for _, c := range members.Refused {
		t.Run("refused/"+c.Name, func(t *testing.T) {
			_, err := ParseDisclosurePack(c.Member)
			assert.ErrorIs(t, err, ErrInvalid)
		})
	}
}

func TestDisclosurePackDigests(t *testing.T) {
	var cases []struct {
		File         string `json:"file"`
		FileDigest   string `json:"file_digest"`
		PolicyDigest string `json:"policy_digest"`
	}
	readPackVector(t, "digests.json", &cases)
	require.Len(t, cases, 3)
	for _, c := range cases {
		octets, err := os.ReadFile(filepath.Join("testdata", "disclosure-pack", c.File))
		require.NoError(t, err)
		sum := sha256.Sum256(octets)
		assert.Equal(t, c.FileDigest, hex.EncodeToString(sum[:]), c.File)
		var file struct {
			Policy json.RawMessage `json:"policy"`
		}
		require.NoError(t, json.Unmarshal(octets, &file))
		p, err := ParseDisclosurePack(file.Policy)
		require.NoError(t, err)
		got, err := p.Digest()
		require.NoError(t, err)
		assert.Equal(t, c.PolicyDigest, got, c.File)
	}
}

func TestDisclosurePackReadsEarlierShapes(t *testing.T) {
	var shapes []struct {
		Name         string          `json:"name"`
		Policy       json.RawMessage `json:"policy"`
		PolicyDigest string          `json:"policy_digest"`
		Reads        json.RawMessage `json:"reads"`
	}
	readPackVector(t, "shapes.json", &shapes)
	require.NotEmpty(t, shapes)
	defs := EarlierDefinitions{ExchangeCorroboration: knownDefinitionDigests(t)[0], ServiceHistory: knownDefinitionDigests(t)[1:]}
	for _, s := range shapes {
		t.Run(s.Name, func(t *testing.T) {
			canonical, err := canonicalJSON(s.Policy)
			require.NoError(t, err)
			assert.Equal(t, s.PolicyDigest, digestBytes(canonical), "a sealed earlier policy keeps its digest")
			// loop's join.sh makes a node whose responder has no
			// standard-history source; every other shape's book answers it.
			book := defs
			book.StandardHistory = s.Name != "loop join.sh default SharePolicy"
			r, err := ReadEarlierPolicy(s.Policy, book)
			require.NoError(t, err)
			got, err := json.Marshal(r)
			require.NoError(t, err)
			assert.JSONEq(t, string(s.Reads), string(got))
		})
	}
}

func TestPolicyCheckVectors(t *testing.T) {
	var cases struct {
		Cases []struct {
			Name     string          `json:"name"`
			Retained *RetainedPolicy `json:"retained"`
			Request  json.RawMessage `json:"request"`
			Reason   string          `json:"reason"`
			Evidence PolicyEvidence  `json:"evidence"`
			Expect   string          `json:"expect"`
			Finding  *struct {
				PolicyDigest string `json:"policy_digest"`
			} `json:"finding"`
		} `json:"cases"`
	}
	readPackVector(t, "check-cases.json", &cases)
	require.Len(t, cases.Cases, 178)
	known := knownDefinitionDigests(t)
	for _, c := range cases.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got := PolicyCheck(PolicyCheckInput{Retained: c.Retained, Request: c.Request, Reason: c.Reason, Evidence: c.Evidence,
				KnownDefinitions: known, RequestDigest: "request", RefusalDigest: "refusal"})
			assert.Equal(t, c.Expect, got.Status, got.Why)
			if got.Status != PolicyMismatch {
				assert.Nil(t, got.Finding)
				return
			}
			require.NotNil(t, got.Finding)
			// A mismatch that needed the carriage statement says it rests on it, and
			// a case sets that evidence only where its verdict needs it.
			assert.Equal(t, c.Evidence.CarriageAuthenticated,
				strings.Contains(got.Why, "rests on the asker's own statement that its carriage authenticated the request"), got.Why)
			assert.Equal(t, PolicyMismatchFinding{Finding: FindingPolicyMismatch, PolicyDigest: c.Retained.PolicyDigest,
				RequestDigest: "request", RefusalDigest: "refusal"}, *got.Finding)
			if c.Finding != nil {
				assert.Equal(t, c.Finding.PolicyDigest, got.Finding.PolicyDigest)
			}
		})
	}
}
