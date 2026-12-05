// SPDX-License-Identifier: Apache-2.0

// Command capsule-verify-records verifies every record in a JSON Lines file
// the `capsule` exporter wrote (capsuleexporter.VerifyRecord: AAC Class 1,
// the Producer Envelope, and its key bound to key_id and to the trusted key),
// and prints one line per record, naming the provenance the record declares,
// with a warning line after it when the record's trace context block is
// malformed (capsuleexporter.BlockProblems; the verdict does not change),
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
	"strings"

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
	os.Exit(run(flag.Arg(0), trusted, os.Stdout))
}

func run(path string, trusted ed25519.PublicKey, out io.Writer) int {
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
			id, verr := capsuleexporter.VerifyRecord(record, trusted)
			if verr != nil {
				failed++
				t.failed++
				fmt.Fprintf(out, "FAIL line %d [provenance %s]: %v\n", count, label, verr)
			} else {
				fmt.Fprintf(out, "ok   %s [provenance %s]\n", id, label)
			}
			warnMalformedBlock(out, record, count, id)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	fmt.Fprintf(out, "%s, %d failed\n", records(count), failed)
	if len(tallies) > 0 {
		fmt.Fprintln(out, "by declared provenance:")
	}
	for _, label := range sortedLabels(tallies) {
		fmt.Fprintf(out, "  %s: %s, %d failed\n", label, records(tallies[label].records), tallies[label].failed)
	}
	if count == 0 || failed > 0 {
		return 1
	}
	return 0
}

// warnMalformedBlock prints one line after the verdict when the record's
// trace context block is malformed (capsule-emit#582). The block is not
// used, and the verdict and exit status stay as they are. The line names
// the record by its line and, only when it verified, its capsule id, and
// prints the problem codes, never the block's values.
func warnMalformedBlock(out io.Writer, record []byte, line int, id string) {
	present, problems := capsuleexporter.RecordBlockProblems(record)
	if !present || len(problems) == 0 {
		return
	}
	name := fmt.Sprintf("line %d", line)
	if id != "" {
		name += " " + id
	}
	fmt.Fprintf(out, "warn %s: trace context (%s block) is malformed (%s); it is not used, and the verdict above is unchanged\n",
		name, capsuleexporter.BlockKey, strings.Join(problems, ", "))
}

type tally struct{ records, failed int }

func records(n int) string {
	if n == 1 {
		return "1 record"
	}
	return fmt.Sprintf("%d records", n)
}

// Labels that are not a declared value. A declared value is always shown as
// its JSON text, so a declared string is quoted and never equals one of these.
const (
	labelNotDeclared = "not declared"
	labelUnreadable  = "unreadable"
	labelDuplicate   = "ambiguous (duplicate key)"
)

// provenanceLabel names the top-level provenance a record line declares: its
// JSON text (a string quoted; another JSON value, with object keys sorted,
// marked as not a string), "not declared" when absent, "unreadable" for a line
// that is not exactly one JSON object, and "ambiguous (duplicate key)" when
// the key appears twice, which the verifier's strict decoder rejects. The key
// is matched exactly, as the verifier matches it, not case-insensitively as
// encoding/json does. capsule-emit's Python status and verify --store print
// the same text, except that a number keeps its spelling here. A lone
// surrogate decodes to U+FFFD in both.
func provenanceLabel(line []byte) string {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return labelUnreadable
	}
	var found any
	seen, duplicate := false, false
	// One buffer for every skipped member, so a large record is not copied
	// member by member into fresh allocations.
	var skip json.RawMessage
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return labelUnreadable
		}
		if key, _ := tok.(string); key != "provenance" {
			if err := dec.Decode(&skip); err != nil {
				return labelUnreadable
			}
			continue
		}
		duplicate = duplicate || seen
		seen = true
		if err := dec.Decode(&found); err != nil {
			return labelUnreadable
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return labelUnreadable
	}
	if _, err := dec.Token(); err != io.EOF {
		return labelUnreadable // trailing data after the object
	}
	if duplicate {
		return labelDuplicate
	}
	if !seen {
		return labelNotDeclared
	}
	// Encode the decoded value: object keys sorted, escapes normalized, and
	// control characters and U+2028/U+2029 escaped, so it is one line.
	var text bytes.Buffer
	enc := json.NewEncoder(&text)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(found); err != nil {
		return labelUnreadable
	}
	// U+0085 (next line) is the one line break the encoder leaves as it is.
	label := strings.ReplaceAll(string(bytes.TrimSuffix(text.Bytes(), []byte("\n"))), "\u0085", `\u0085`)
	if _, ok := found.(string); ok {
		return label
	}
	return label + " (not a string)"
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
