// SPDX-License-Identifier: Apache-2.0

// Command capsule-verify-records verifies every record in a JSON Lines file
// the `capsule` exporter wrote (capsuleexporter.VerifyRecord: AAC Class 1,
// the Producer Envelope, and its key bound to key_id and to the trusted key),
// and prints one line per record. It exits non-zero if any record fails or
// the file holds no record.
//
//	capsule-verify-records -public-key-file pub.pem records.jsonl
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"os"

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
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 1<<20), 16<<20)
	count, failed := 0, 0
	for scanner.Scan() {
		count++
		id, err := capsuleexporter.VerifyRecord(scanner.Bytes(), trusted)
		if err != nil {
			failed++
			fmt.Printf("FAIL line %d: %v\n", count, err)
			continue
		}
		fmt.Printf("ok   %s\n", id)
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fmt.Printf("%d records, %d failed\n", count, failed)
	if count == 0 || failed > 0 {
		return 1
	}
	return 0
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
