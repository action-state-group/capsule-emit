// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/action-state-group/capsule-emit/go/otelcollector/capsuleexporter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testdata holds a record an ML-DSA-65 key signed (the module's pinned root
// release does not sign ML-DSA), that key's public half and another key's.
func TestCommandVerifiesMLDSARecords(t *testing.T) {
	check := func(key, records string) (int, string) {
		var out, errOut bytes.Buffer
		code := command([]string{"-public-key-file", key, records}, &out, &errOut)
		return code, out.String() + errOut.String()
	}
	records := filepath.Join("testdata", "mldsa65.ndjson")
	code, out := check(filepath.Join("testdata", "mldsa65.pub.pem"), records)
	assert.Equal(t, 0, code, out)
	assert.Contains(t, out, "1 record, 0 failed")

	code, out = check(filepath.Join("testdata", "mldsa65-other.pub.pem"), records)
	assert.Equal(t, 1, code, out)

	// ML-DSA-87 under CNSA 2.0 names its key by a SHA-384 thumbprint.
	cnsa := filepath.Join("testdata", "mldsa87.ndjson")
	code, out = check(filepath.Join("testdata", "mldsa87.pub.pem"), cnsa)
	assert.Equal(t, 0, code, out)
	code, out = check(filepath.Join("testdata", "mldsa65.pub.pem"), cnsa)
	assert.Equal(t, 1, code, out)

	// The Ed25519 trust list never authorizes an ML-DSA signer, whatever
	// bytes are put in it.
	line, err := os.ReadFile(records)
	require.NoError(t, err)
	key, err := loadPublicKey(filepath.Join("testdata", "mldsa65.pub.pem"))
	require.NoError(t, err)
	_, err = capsuleexporter.VerifyRecordTrustedKeys(line, [][]byte{key})
	require.NoError(t, err)
	_, err = capsuleexporter.VerifyRecordTrusted(line, []ed25519.PublicKey{key})
	assert.Error(t, err)

	// A key_id that is not the envelope's kid.
	data, err := os.ReadFile(records)
	require.NoError(t, err)
	var record map[string]any
	require.NoError(t, json.Unmarshal(data, &record))
	record["key_id"] = hex.EncodeToString(make([]byte, 32))
	tampered, err := json.Marshal(record)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "tampered.ndjson")
	require.NoError(t, os.WriteFile(path, tampered, 0o644))
	code, out = check(filepath.Join("testdata", "mldsa65.pub.pem"), path)
	assert.Equal(t, 1, code, out)
	assert.Contains(t, out, "key_id")
}
