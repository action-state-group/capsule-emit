package jsonl

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReadRawLine covers lines at and past the read buffer, including how the
// fragment loop of a long line ends.
func TestReadRawLine(t *testing.T) {
	full := strings.Repeat("a", lineBufferSize)
	long := strings.Repeat("b", 3*lineBufferSize+7) + "\n"
	for name, input := range map[string][]string{
		"empty":                     {},
		"short lines":               {"x\n", "\n", "torn"},
		"fills the buffer":          {full[1:] + "\n", "next\n"},
		"long line then short":      {long, "next\n"},
		"long torn line":            {long[:len(long)-1]},
		"torn at a buffer multiple": {full + full},
	} {
		t.Run(name, func(t *testing.T) {
			r := bufio.NewReaderSize(strings.NewReader(strings.Join(input, "")), lineBufferSize)
			for i, want := range input {
				got, err := readRawLine(r)
				require.NoError(t, err)
				require.True(t, string(got) == want, "line %d: got %d bytes, want %d", i, len(got), len(want))
			}
			got, err := readRawLine(r)
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}

	t.Run("read error inside a long line", func(t *testing.T) {
		failure := errors.New("boom")
		r := bufio.NewReaderSize(io.MultiReader(strings.NewReader(full+full), iotest.ErrReader(failure)), lineBufferSize)
		got, err := readRawLine(r)
		require.ErrorIs(t, err, failure)
		assert.Nil(t, got)
	})
}

// BenchmarkReadRawLine shows what one line costs: nothing for a line within the
// read buffer, and the fragment copies plus one result buffer past it.
func BenchmarkReadRawLine(b *testing.B) {
	for name, size := range map[string]int{"short": 4 << 10, "long=8MiB": 8 << 20} {
		b.Run(name, func(b *testing.B) {
			data := append(bytes.Repeat([]byte("a"), size), '\n')
			src := bytes.NewReader(data)
			br := bufio.NewReaderSize(src, lineBufferSize)
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				src.Reset(data)
				br.Reset(src)
				if line, err := readRawLine(br); err != nil || len(line) != len(data) {
					b.Fatal(len(line), err)
				}
			}
		})
	}
}
