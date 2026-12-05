// SPDX-License-Identifier: Apache-2.0

// Command capsule-verify-records verifies every record in a JSON Lines file
// the `capsule` exporter wrote (capsuleexporter.VerifyRecord: AAC Class 1,
// the Producer Envelope, and its key bound to key_id and to the trusted key),
// and prints one line per record, naming the provenance the record declares,
// then the totals split by that provenance, so records sealed by a collector
// are never counted together with records from another producer tier. It
// exits non-zero if any record fails or the file holds no record.
//
//	capsule-verify-records -public-key-file pub.pem records.jsonl
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/action-state-group/capsule-emit/go/otelcollector/capsuleexporter"
)

func main() {
	keyFile := flag.String("public-key-file", "", "PEM PKIX Ed25519 public key the records must be signed with (required)")
	flag.Parse()
	if *keyFile == "" || flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: capsule-verify-records -public-key-file pub.pem records.jsonl")
		os.Exit(2)
	}
	trusted, err := loadPublicKey(*keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Exit(run(flag.Arg(0), trusted))
}

func run(path string, trusted ed25519.PublicKey) int {
	file, err := os.Open(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer file.Close()
	// No line-length limit: a record holds an allow-listed value as large as
	// the receiver accepted.
	reader := bufio.NewReader(file)
	count, failed := 0, 0
	tallies := map[string]*tally{}
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			count++
			record := bytes.TrimSuffix(line, []byte("\n"))
			label := provenanceLabel(record)
			t := tallies[label]
			if t == nil {
				t = &tally{}
				tallies[label] = t
			}
			t.records++
			if id, verr := capsuleexporter.VerifyRecord(record, trusted); verr != nil {
				failed++
				t.failed++
				fmt.Printf("FAIL line %d [provenance %s]: %v\n", count, label, verr)
			} else {
				fmt.Printf("ok   %s [provenance %s]\n", id, label)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	fmt.Printf("%d records, %d failed\n", count, failed)
	for _, label := range sortedLabels(tallies) {
		fmt.Printf("  provenance %s: %d records, %d failed\n", label, tallies[label].records, tallies[label].failed)
	}
	if count == 0 || failed > 0 {
		return 1
	}
	return 0
}

type tally struct{ records, failed int }

// Labels that are not a declared value. A declared value is always shown as
// its JSON text, so a declared string is quoted and never equals one of these.
const (
	labelNotDeclared = "not declared"
	labelUnreadable  = "unreadable"
	labelDuplicate   = "ambiguous (duplicate key)"
)

// provenanceLabel names the top-level provenance a record line declares: its
// JSON text (a string quoted; another JSON value marked as not a string),
// "not declared" when absent, "unreadable" for a line that is not a JSON
// object, and "ambiguous (duplicate key)" when the key appears twice, which
// the verifier's strict decoder rejects. The key is matched exactly, as the
// verifier matches it, not case-insensitively as encoding/json does.
func provenanceLabel(line []byte) string {
	dec := json.NewDecoder(bytes.NewReader(line))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return labelUnreadable
	}
	var found json.RawMessage
	seen := false
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return labelUnreadable
		}
		key, _ := tok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return labelUnreadable
		}
		if key == "provenance" {
			if seen {
				return labelDuplicate
			}
			seen, found = true, value
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return labelUnreadable
	}
	if !seen {
		return labelNotDeclared
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, found); err != nil {
		return labelUnreadable
	}
	var text string
	if compact.Len() > 0 && compact.Bytes()[0] == '"' && json.Unmarshal(found, &text) == nil {
		// Re-encode so a control character cannot break the line.
		var quoted bytes.Buffer
		enc := json.NewEncoder(&quoted)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(text) // a decoded string always encodes
		return string(bytes.TrimSuffix(quoted.Bytes(), []byte("\n")))
	}
	return compact.String() + " (not a string)"
}

// sortedLabels orders declared values first, then not declared, ambiguous
// and unreadable lines.
func sortedLabels(tallies map[string]*tally) []string {
	rank := map[string]int{labelNotDeclared: 1, labelDuplicate: 2, labelUnreadable: 3}
	labels := make([]string, 0, len(tallies))
	for label := range tallies {
		labels = append(labels, label)
	}
	sort.Slice(labels, func(i, j int) bool {
		if rank[labels[i]] != rank[labels[j]] {
			return rank[labels[i]] < rank[labels[j]]
		}
		return labels[i] < labels[j]
	})
	return labels
}

func loadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%s: expected a PEM PUBLIC KEY", path)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return key, nil
}
