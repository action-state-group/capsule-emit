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
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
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
	// No line-length limit: a record holds an allow-listed value as large as
	// the receiver accepted.
	reader := bufio.NewReader(file)
	count, failed := 0, 0
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			count++
			if id, verr := capsuleexporter.VerifyRecord(bytes.TrimSuffix(line, []byte("\n")), trusted); verr != nil {
				failed++
				fmt.Printf("FAIL line %d: %v\n", count, verr)
			} else {
				fmt.Printf("ok   %s\n", id)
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
