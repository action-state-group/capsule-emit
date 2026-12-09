// SPDX-License-Identifier: Apache-2.0

// Command capsule-verify-records verifies every record in one or more JSON
// Lines files (capsuleexporter.VerifyRecordTrusted: AAC Class 1, the Producer
// Envelope, and its key bound to key_id and to one of the trusted keys), such
// as the file the `capsule` exporter wrote and an application's exported
// ledger. It prints one line per record, naming the provenance the record
// declares, with a warning line after it when the record's trace context block
// is malformed (capsuleexporter.BlockProblems; the verdict does not change),
// then the totals split by that provenance, so records sealed by a collector
// are never counted together with records from another producer tier. With
// several files, or when two records name one span, it then lists the verified
// records by the span their block names (capsuleexporter.RecordSpan). It exits
// non-zero if any record fails or a file holds no record.
//
//	capsule-verify-records -public-key-file pub.pem [-public-key-file more.pem] records.jsonl [more.jsonl ...]
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/action-state-group/capsule-emit/go/otelcollector/capsuleexporter"
)

const usage = "usage: capsule-verify-records -public-key-file pub.pem [-public-key-file more.pem] records.jsonl [more.jsonl ...]"

func main() {
	os.Exit(command(os.Args[1:], os.Stdout, os.Stderr))
}

// command parses args, loads the trusted keys and runs the report.
func command(args []string, out, errOut io.Writer) int {
	flags := flag.NewFlagSet("capsule-verify-records", flag.ContinueOnError)
	flags.SetOutput(errOut)
	var keyFiles []string
	flags.Func("public-key-file", "PEM PKIX Ed25519, ML-DSA-65 or ML-DSA-87 public key of a trusted producer: a record signed by any other key is refused (required; repeat for several)", func(path string) error {
		keyFiles = append(keyFiles, path)
		return nil
	})
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if len(keyFiles) == 0 || flags.NArg() == 0 {
		fmt.Fprintln(errOut, usage)
		return 2
	}
	trusted := make([][]byte, 0, len(keyFiles))
	for _, path := range keyFiles {
		key, err := loadPublicKey(path)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		trusted = append(trusted, key)
	}
	return run(flags.Args(), trusted, out, errOut)
}

// report is what accumulates across the input files.
type report struct {
	out     io.Writer
	trusted [][]byte
	// several says there is more than one input, so a diagnostic names the
	// file with its line.
	several            bool
	count, failed      int
	tallies            map[string]*tally
	spans              capsuleexporter.SpanGroups
	noBlock, malformed int
}

func run(paths []string, trusted [][]byte, out, errOut io.Writer) int {
	// Every input is opened before the first verdict, so a mistyped path
	// never leaves a partial report.
	files := make([]*os.File, 0, len(paths))
	defer func() {
		for _, file := range files {
			file.Close()
		}
	}()
	for _, path := range paths {
		file, err := openInput(path)
		if err != nil {
			fmt.Fprintf(errOut, "%s: %v\n", shown(path), cause(err))
			return 2
		}
		files = append(files, file)
	}
	r := &report{out: out, trusted: trusted, several: len(paths) > 1, tallies: map[string]*tally{}}
	var empty []string
	for i, file := range files {
		before := r.count
		if line, err := r.read(paths[i], file); err != nil {
			fmt.Fprintf(errOut, "%s:%d: %v\n", shown(paths[i]), line, cause(err))
			return 2
		}
		if r.count == before {
			empty = append(empty, paths[i])
		}
	}
	if r.several {
		for _, path := range empty {
			fmt.Fprintf(out, "FAIL %s: holds no record\n", shown(path))
		}
	}
	fmt.Fprintf(out, "%s, %d failed\n", records(r.count), r.failed)
	if len(r.tallies) > 0 {
		fmt.Fprintln(out, "by declared provenance:")
	}
	for _, label := range sortedLabels(r.tallies) {
		fmt.Fprintf(out, "  %s: %s, %d failed\n", label, records(r.tallies[label].records), r.tallies[label].failed)
	}
	r.printSpans()
	if len(empty) > 0 || r.failed > 0 {
		return 1
	}
	return 0
}

// shown is path as the report prints it: quoted when it holds a character that
// is not printable, so a file name never adds a line to the report.
func shown(path string) string {
	if strings.IndexFunc(path, func(c rune) bool { return !unicode.IsPrint(c) }) < 0 {
		return path
	}
	return strconv.Quote(path)
}

// cause is err without the path an *os.PathError repeats unquoted.
func cause(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err
	}
	return err
}

func openInput(path string) (*os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && info.IsDir() {
		err = errors.New("is a directory, not a JSON Lines file")
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// read verifies each line of one input. On a read error it returns the line
// being read.
func (r *report) read(path string, file io.Reader) (int, error) {
	// No line-length limit: a record holds an allow-listed value as large as
	// the receiver accepted.
	reader := bufio.NewReader(file)
	number := 0
	for {
		line, err := reader.ReadBytes('\n')
		// A read error can come with part of a line, which is not a record.
		if err != nil && err != io.EOF {
			return number + 1, err
		}
		if len(line) > 0 {
			number++
			r.record(path, number, bytes.TrimSuffix(line, []byte("\n")))
		}
		if err == io.EOF {
			return number, nil
		}
	}
}

func (r *report) record(path string, number int, record []byte) {
	r.count++
	label := provenanceLabel(record)
	t := r.tallies[label]
	if t == nil {
		t = &tally{}
		r.tallies[label] = t
	}
	t.records++
	where := fmt.Sprintf("line %d", number)
	if r.several {
		where = fmt.Sprintf("%s:%d", shown(path), number)
	}
	id, err := capsuleexporter.VerifyRecordTrustedKeys(record, r.trusted)
	if err != nil {
		r.failed++
		t.failed++
		fmt.Fprintf(r.out, "FAIL %s [provenance %s]: %v\n", where, label, err)
	} else {
		fmt.Fprintf(r.out, "ok   %s [provenance %s]\n", id, label)
	}
	warnMalformedBlock(r.out, record, where, id)
	if err != nil {
		return // a record that failed is never grouped
	}
	span, status := capsuleexporter.RecordSpan(record)
	switch status {
	case capsuleexporter.SpanNoBlock:
		r.noBlock++
	case capsuleexporter.SpanMalformed:
		r.malformed++
	default:
		r.spans.Add(span, capsuleexporter.SpanMember{Source: shown(path), Line: number, CapsuleID: id, Provenance: label})
	}
}

// printSpans lists the verified records by span. A single input in which no
// span has two records prints nothing here.
func (r *report) printSpans() {
	groups := r.spans.Groups()
	// Groups are sorted by size, so the first says whether any span has two.
	if !r.several && (len(groups) == 0 || len(groups[0].Members) < 2) {
		return
	}
	if len(groups) == 0 {
		fmt.Fprintln(r.out, "by span: no verified record names a span")
	} else {
		fmt.Fprintln(r.out, "by span (trace and span id digests; records listed together name the same span, and none is evidence for another):")
	}
	for _, group := range groups {
		fmt.Fprintf(r.out, "  trace %s span %s: %s\n", group.Span.TraceDigest, group.Span.SpanDigest, records(len(group.Members)))
		for _, m := range group.Members {
			fmt.Fprintf(r.out, "    %s:%d %s [provenance %s]\n", m.Source, m.Line, m.CapsuleID, m.Provenance)
		}
	}
	var left []string
	for _, reason := range []struct {
		count int
		text  string
	}{{r.failed, "failed verification"}, {r.malformed, "with malformed trace context"}, {r.noBlock, "with no trace context"}} {
		if reason.count > 0 {
			left = append(left, fmt.Sprintf("%d %s", reason.count, reason.text))
		}
	}
	if len(left) > 0 {
		fmt.Fprintf(r.out, "not grouped: %s\n", strings.Join(left, ", "))
	}
}

// warnMalformedBlock prints one line after the verdict when the record's
// trace context block is malformed (capsule-emit#582). The block is not
// used, and the verdict and exit status stay as they are. The line names
// the record by its place (line, or file and line) and, only when it
// verified, its capsule id, and
// prints the problem codes, never the block's values.
func warnMalformedBlock(out io.Writer, record []byte, where, id string) {
	present, problems := capsuleexporter.RecordBlockProblems(record)
	if !present || len(problems) == 0 {
		return
	}
	name := where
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

func loadPublicKey(path string) ([]byte, error) {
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
	switch key := parsed.(type) {
	case ed25519.PublicKey:
		return key, nil
	case *mldsa.PublicKey:
		if raw := key.Bytes(); len(raw) == mldsa.MLDSA65PublicKeySize || len(raw) == mldsa.MLDSA87PublicKeySize {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("%s: not an Ed25519, ML-DSA-65 or ML-DSA-87 key", path)
}
