package parser

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func matchLines(t *testing.T, log, query string, from, to time.Time) *LineMatches {
	t.Helper()
	res, err := MatchLines(context.Background(), strings.NewReader(log), query, from, to)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// The archive search stops at maxLineHitsPerFile, which the viewer used to
// show as the file's total, leaving the matches after it unreachable.
func TestMatchLinesGoesPastTheArchiveSearchCap(t *testing.T) {
	n := maxLineHitsPerFile*3 + 7
	res := matchLines(t, strings.Repeat("a needle\nhay\n", n), "needle", time.Time{}, time.Time{})
	if res.Total != n || len(res.Lines) != n || res.Lines[n-1] != 2*n-1 {
		t.Errorf("got total %d, %d lines; want %d", res.Total, len(res.Lines), n)
	}
	if res.Partial != "" {
		t.Errorf("a complete scan is marked partial: %q", res.Partial)
	}
}

func TestMatchLinesCountStaysExactPastTheListLimit(t *testing.T) {
	res := matchLines(t, strings.Repeat("needle\n", maxMatchLines+5), "needle", time.Time{}, time.Time{})
	if res.Total != maxMatchLines+5 || len(res.Lines) != maxMatchLines {
		t.Errorf("got total %d and %d lines", res.Total, len(res.Lines))
	}
}

// Matches must be exactly the matching lines the time-filtered raw view shows.
func TestMatchLinesTimeRangeAgreesWithRawView(t *testing.T) {
	from, to := at("2026-08-24 15:10:00"), at("2026-08-24 15:11:00")
	formats := map[string]func(string) string{
		"iso": func(c string) string { return "2026-08-24 " + c + " event" },
	}
	for name, f := range gpFilterFormats {
		formats[name] = f
	}
	for name, line := range formats {
		log := strings.Join([]string{
			"error before any timestamp",
			line("15:09:59") + " error", "  error continued",
			line("15:10:00") + " fine", "  error continued",
			line("15:10:30") + " error",
			line("15:11:01") + " error",
		}, "\n") + "\n"
		for _, r := range [][2]time.Time{{from, to}, {from, {}}, {{}, to}, {{}, {}}} {
			want := []int{}
			for _, l := range strings.Split(rawFiltered(t, log, r[0], r[1]), "\n") {
				num, text, _ := strings.Cut(l, "\t")
				if strings.Contains(text, "error") {
					n, _ := strconv.Atoi(num)
					want = append(want, n)
				}
			}
			if got := matchLines(t, log, "error", r[0], r[1]); !reflect.DeepEqual(got.Lines, want) {
				t.Errorf("%s %v: got %v, want %v", name, r, got.Lines, want)
			}
		}
		if got := matchLines(t, log, "error", from, to).Lines; !reflect.DeepEqual(got, []int{5, 6}) {
			t.Errorf("%s: got %v, want lines 5 and 6", name, got)
		}
	}
}

func TestMatchLinesQueryLanguage(t *testing.T) {
	log := "cpu 5\nCPU 50\nmem 90\n"
	for q, want := range map[string][]int{
		"cpu":            {1, 2},
		"cpu -A 1":       {1, 2}, // context lines are not matches
		"cpu | $2 > 10":  {2},
		"cpu OR mem":     {1, 2, 3},
		"NOT cpu":        {3},
		`/^(?:mem|cpu)/`: {1, 2, 3},
	} {
		if got := matchLines(t, log, q, time.Time{}, time.Time{}); !reflect.DeepEqual(got.Lines, want) {
			t.Errorf("%s: got %v, want %v", q, got.Lines, want)
		}
	}
}

type cancelAfter struct {
	r      io.Reader
	n      int
	cancel func()
}

func (c *cancelAfter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n -= n; c.n < 0 {
		c.cancel()
	}
	return n, err
}

func TestMatchLinesSaysWhenItIsPartial(t *testing.T) {
	log := strings.Repeat("needle\n", 200000)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res, err := MatchLines(ctx, &cancelAfter{strings.NewReader(log), len(log) / 2, cancel}, "needle", time.Time{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Partial == "" || res.Total == 0 || res.Total >= 200000 {
		t.Errorf("stopped midway: total %d, partial %q", res.Total, res.Partial)
	}

	long := matchLines(t, "needle\n"+strings.Repeat("x", 5<<20)+"\nneedle\n", "needle", time.Time{}, time.Time{})
	if long.Partial == "" || long.Total != 1 {
		t.Errorf("overlong line: total %d, partial %q", long.Total, long.Partial)
	}
}

func TestOpenEntryReadsBlobOrArchive(t *testing.T) {
	tgz := buildMultiTgz(t, map[string]string{"var/log/a.log": "alpha\n", "var/log/b.log": "beta\n"})
	idx, err := BuildSearchIndex(bytes.NewReader(tgz), filepath.Join(t.TempDir(), "x.sblob"))
	if err != nil {
		t.Fatal(err)
	}
	gone := *idx
	gone.BlobPath += ".missing"
	for name, i := range map[string]*SearchIndex{"indexed": idx, "no index": nil, "blob missing": &gone} {
		r, done, err := OpenEntry(i, bytes.NewReader(tgz), "var/log/b.log")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if b, _ := io.ReadAll(r); string(b) != "beta\n" {
			t.Errorf("%s: read %q", name, b)
		}
		done()
		if _, _, err := OpenEntry(i, bytes.NewReader(tgz), "nope"); !errors.Is(err, ErrEntryNotFound) {
			t.Errorf("%s: unknown path gave %v", name, err)
		}
	}
}
