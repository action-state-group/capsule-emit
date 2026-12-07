// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestMeasurePruneGrowth prints the store growth of one simulated day of the
// cadence (evidencebook#1356). It runs only with EB_MEASURE_PRUNE=1, so the
// suite stays fast; it uses no API this change adds, so the same file measures
// a build without pruning:
//
//	EB_MEASURE_PRUNE=1 go test -run TestMeasurePruneGrowth -count=1 -v .
//
// EB_MEASURE_DEALS (default 30) live deals take EB_MEASURE_STEPS (default 48)
// deal steps spread over the day's 288 ticks, and every tick is witnessed.
// Each figure is the growth of the day after a first, warm-up day, in bytes:
// the sum of the column lengths of each table, and the SQLite file's live
// pages. The ML-DSA-65 figures re-size every stored checkpoint statement: the
// CLL checkpoint parser accepts only Ed25519 records, so nothing can be
// signed with ML-DSA-65 here, and a statement grows by its signature (3,309
// bytes against 64) and its key id, the raw public key (1,952 against 32).
func TestMeasurePruneGrowth(t *testing.T) {
	if os.Getenv("EB_MEASURE_PRUNE") != "1" {
		t.Skip("set EB_MEASURE_PRUNE=1 to measure")
	}
	envInt := func(name string, def int) int {
		if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return v
		}
		return def
	}
	deals, steps := envInt("EB_MEASURE_DEALS", 30), envInt("EB_MEASURE_STEPS", 48)
	const mldsaDelta = (3309 - 64) + (1952 - 32)
	for _, migrated := range []bool{false, true} {
		ctx := context.Background()
		f := newShelfFixture(t)
		shelf := f.open(t)
		var c *Cadence
		var values *statusValues
		if migrated {
			c, values = newStampCadence(t, shelf)
		} else {
			c, _ = newCadence(t, shelf)
		}
		books := make([]*Book, deals)
		for i := range books {
			books[i] = mustOpenBook(t, shelf, fmt.Sprintf("deal/d%03d", i))
			mustAppend(t, books[i], observation("s", "0"))
			if migrated {
				values.set(books[i].id, `{"step":0}`)
			}
		}
		now := tickTime
		step := 0
		tickOnce := func(appends int) {
			if appends > 0 {
				b := books[step%deals]
				step++
				mustAppend(t, b, observation("s", fmt.Sprint(step)))
				if migrated {
					values.set(b.id, fmt.Sprintf(`{"step":%d}`, step))
				}
			}
			res, err := c.Tick(ctx, now)
			if err != nil || !res.Ticked {
				t.Fatalf("tick %v %v", err, res.Ticked)
			}
			mustWitness(t, c, res.Tick.N)
			now = res.DueNext.Add(time.Second)
		}
		if migrated {
			tickOnce(0)
			if err := c.Migrate(ctx, now); err != nil {
				t.Fatal(err)
			}
			now = now.Add(6 * time.Minute)
		}
		fileBytes := func() int64 {
			var pages, free, size int64
			_ = shelf.db.QueryRow(`PRAGMA page_count`).Scan(&pages)
			_ = shelf.db.QueryRow(`PRAGMA freelist_count`).Scan(&free)
			_ = shelf.db.QueryRow(`PRAGMA page_size`).Scan(&size)
			return (pages - free) * size
		}
		day := func() (map[string]int64, int64) {
			before, fileBefore := measureTables(t, shelf), fileBytes()
			for i := 0; i < 288; i++ {
				a := 0
				if steps > 0 && i%(288/steps) == 0 {
					a = 1
				}
				tickOnce(a)
			}
			after := measureTables(t, shelf)
			d := map[string]int64{}
			for k, v := range after {
				d[k] = v - before[k]
			}
			return d, fileBytes() - fileBefore
		}
		day()
		d, file := day()
		var keys []string
		var total int64
		for k, v := range d {
			if v != 0 {
				keys = append(keys, k)
				total += v
			}
		}
		sort.Strings(keys)
		// What a statement is in each place, counted over the measured day.
		var tickStatements, leafCopies, bookStatements int64
		_ = shelf.db.QueryRow(`SELECT COUNT(*) FROM cadence_ticks WHERE checkpoint_size > 0 AND tick > (SELECT MAX(tick) - 288 FROM cadence_ticks)`).Scan(&tickStatements)
		_ = shelf.db.QueryRow(`SELECT COUNT(*) FROM cadence_ticks, json_each(leaves, '$.deals') AS j WHERE tick > (SELECT MAX(tick) - 288 FROM cadence_ticks) AND json_extract(j.value, '$.statement') IS NOT NULL`).Scan(&leafCopies)
		_ = shelf.db.QueryRow(`SELECT COUNT(*) FROM book_checkpoints`).Scan(&bookStatements)
		var bookDay int64 // book checkpoints cut in the measured day: the growth of the table, in rows
		if row := d["book_checkpoints"]; row > 0 {
			var avg float64
			_ = shelf.db.QueryRow(`SELECT COALESCE(AVG(LENGTH(checkpoint)), 1) FROM book_checkpoints`).Scan(&avg)
			if avg < 1 {
				avg = 1
			}
			bookDay = int64(float64(row) / avg)
		}
		// Every place a checkpoint statement lives is found, not assumed.
		var homes []string
		seen := map[string]bool{}
		for _, q := range []string{
			`SELECT checkpoint FROM cadence_ticks ORDER BY tick DESC LIMIT 1`,
			`SELECT checkpoint FROM book_checkpoints LIMIT 1`,
			`SELECT json_extract(j.value, '$.statement') FROM cadence_ticks, json_each(leaves, '$.deals') AS j WHERE json_extract(j.value, '$.statement') IS NOT NULL LIMIT 1`,
		} {
			var sample any
			if err := shelf.db.QueryRow(q).Scan(&sample); err != nil || sample == nil {
				continue
			}
			var raw []byte
			switch v := sample.(type) {
			case []byte:
				raw = v
			case string:
				raw, _ = base64.RawURLEncoding.DecodeString(v)
			}
			for _, h := range statementHomes(t, shelf, raw) {
				if !seen[h] {
					seen[h] = true
					homes = append(homes, h)
				}
			}
		}
		sort.Strings(homes)
		ed := d["cadence_ticks"]
		mlLeaf := leafCopies * mldsaDelta * 4 / 3
		mlTick := tickStatements * mldsaDelta
		mlBook := bookDay * mldsaDelta
		fmt.Printf("path=%s deals=%d steps/day=%d ticks/day=288\n", map[bool]string{false: "unmigrated tick", true: "migrated stamp"}[migrated], deals, steps)
		fmt.Printf("  Ed25519 growth/day: %d B (column lengths), %d B (file live pages)\n", total, file)
		for _, k := range keys {
			fmt.Printf("    %-24s %d\n", k, d[k])
		}
		fmt.Printf("  statements in the day: %d cadence checkpoints, %d leaf copies, %d book checkpoints cut; found in: %s\n", tickStatements, leafCopies, bookDay, strings.Join(homes, ", "))
		fmt.Printf("  ML-DSA-65-sized growth/day: %d B (column lengths) = Ed25519 + %d (cadence checkpoints) + %d (leaf copies, base64) + %d (book checkpoints)\n", total+mlTick+mlLeaf+mlBook, mlTick, mlLeaf, mlBook)
		_ = ed
		_ = bookStatements
	}
}

// statementHomes lists each table and column that holds the statement, raw
// or as base64url text.
func statementHomes(t *testing.T, shelf *Shelf, statement []byte) []string {
	t.Helper()
	text := base64.RawURLEncoding.EncodeToString(statement)
	rows, err := shelf.db.Query(`SELECT m.name, p.name FROM sqlite_master AS m, pragma_table_info(m.name) AS p WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	var cols [][2]string
	for rows.Next() {
		var table, col string
		if err := rows.Scan(&table, &col); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, [2]string{table, col})
	}
	_ = rows.Close()
	var homes []string
	for _, tc := range cols {
		var n int
		q := fmt.Sprintf(`SELECT COUNT(*) FROM %q WHERE instr(CAST(%q AS BLOB), ?) > 0 OR instr(CAST(%q AS BLOB), ?) > 0`, tc[0], tc[1], tc[1])
		if err := shelf.db.QueryRow(q, statement, []byte(text)).Scan(&n); err == nil && n > 0 {
			homes = append(homes, tc[0]+"."+tc[1])
		}
	}
	return homes
}

func measureTables(t *testing.T, s *Shelf) map[string]int64 {
	t.Helper()
	rows, err := s.db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	_ = rows.Close()
	out := map[string]int64{}
	for _, n := range names {
		cols, err := s.db.Query(fmt.Sprintf(`SELECT name FROM pragma_table_info('%s')`, n))
		if err != nil {
			t.Fatal(err)
		}
		var parts []string
		for cols.Next() {
			var c string
			if err := cols.Scan(&c); err != nil {
				t.Fatal(err)
			}
			parts = append(parts, fmt.Sprintf("COALESCE(LENGTH(%q),0)", c))
		}
		_ = cols.Close()
		var b int64
		if err := s.db.QueryRow(fmt.Sprintf(`SELECT COALESCE(SUM(%s),0) FROM %q`, strings.Join(parts, "+"), n)).Scan(&b); err != nil {
			t.Fatal(err)
		}
		out[n] = b
	}
	return out
}
