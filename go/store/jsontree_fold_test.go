// SPDX-License-Identifier: Apache-2.0

package store

import (
	"os"
	"regexp"
	"strconv"
	"testing"
	"unicode"

	"github.com/stretchr/testify/require"
)

// The Rust crate refuses keys that differ only by case with Go's own simple
// folding (rejectFoldedKeys), from a table of Go's Unicode data
// (rust/capsule-emit-store/src/gojson_fold.rs). This fails when Go's tables, after
// a Go upgrade, no longer give that table; regenerate it from foldKey.
func TestRustFoldTableIsGos(t *testing.T) {
	text, err := os.ReadFile("../../rust/capsule-emit-store/src/gojson_fold.rs")
	require.NoError(t, err)
	var want [][2]rune
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		if least := []rune(foldKey(string(r)))[0]; least != r {
			want = append(want, [2]rune{r, least})
		}
	}
	var got [][2]rune
	for _, m := range regexp.MustCompile(`\(0x([0-9a-f]+), 0x([0-9a-f]+)\)`).FindAllStringSubmatch(string(text), -1) {
		r, err := strconv.ParseInt(m[1], 16, 32)
		require.NoError(t, err)
		least, err := strconv.ParseInt(m[2], 16, 32)
		require.NoError(t, err)
		got = append(got, [2]rune{rune(r), rune(least)})
	}
	require.Equal(t, want, got)
}
