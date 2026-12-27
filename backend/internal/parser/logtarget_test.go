package parser

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func at(s string) time.Time {
	t, err := time.Parse("2006-01-02 15:04:05", s)
	if err != nil {
		panic(err)
	}
	return t
}

// One line a second from 10:00:00.
func secondsLog(n int) string {
	var b strings.Builder
	start := at("2026-01-02 10:00:00")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%s event %d\n", start.Add(time.Duration(i)*time.Second).Format("2006-01-02 15:04:05"), i)
	}
	return b.String()
}

func TestPageAtLineAndTime(t *testing.T) {
	log := secondsLog(250)
	for _, c := range []struct {
		name         string
		target       LogTarget
		offset, line int
	}{
		{"line on the third page", LogTarget{Line: 230}, 200, 230},
		{"last line of a page", LogTarget{Line: 100}, 0, 100},
		{"first line of a page", LogTarget{Line: 101}, 100, 101},
		{"line past the end", LogTarget{Line: 9999}, 200, 250},
		{"exact time", LogTarget{At: at("2026-01-02 10:02:00")}, 100, 121},
		{"time before the log", LogTarget{At: at("2020-01-01 00:00:00")}, 0, 1},
		{"time after the log", LogTarget{At: at("2030-01-01 00:00:00")}, 200, 250},
	} {
		page, st, found := StructureLogPageAt(strings.NewReader(log), time.Time{}, time.Time{}, 0, 100, c.target)
		if found.Offset != c.offset || found.Line != c.line {
			t.Errorf("%s: offset %d line %d, want %d/%d", c.name, found.Offset, found.Line, c.offset, c.line)
		}
		if st.Total != 250 {
			t.Errorf("%s: total = %d", c.name, st.Total)
		}
		if page[0].Line > c.line || page[len(page)-1].Line < c.line {
			t.Errorf("%s: page holds lines %d-%d, not %d", c.name, page[0].Line, page[len(page)-1].Line, c.line)
		}
	}
}

// Offsets count filtered entries, so the page has to be found after filtering.
func TestPageAtCountsFilteredEntries(t *testing.T) {
	_, st, found := StructureLogPageAt(strings.NewReader(secondsLog(250)),
		at("2026-01-02 10:02:00"), time.Time{}, 0, 100, LogTarget{Line: 230})
	if st.Total != 130 || found.Offset != 100 || found.Line != 230 {
		t.Errorf("total %d offset %d line %d, want 130/100/230", st.Total, found.Offset, found.Line)
	}
}

func TestPageAtNearestWhenTimeStepsBackwards(t *testing.T) {
	log := "2026-01-02 10:00:00 a\n2026-01-02 12:00:00 b\n2026-01-02 11:00:00 c\n2026-01-02 13:00:00 d\n"
	_, _, found := StructureLogPageAt(strings.NewReader(log), time.Time{}, time.Time{}, 0, 100,
		LogTarget{At: at("2026-01-02 11:05:00")})
	if found.Line != 3 {
		t.Errorf("line = %d, want 3", found.Line)
	}
}

// GlobalProtect timestamps carry milliseconds.
func TestPageAtGlobalProtectMillis(t *testing.T) {
	log := `(P1-T2)Info (1): 08/18/26 13:55:40:100 first
(P1-T2)Info (1): 08/18/26 13:55:40:900 second
(P1-T2)Info (1): 08/18/26 13:55:43:000 third
`
	_, _, found := StructureLogPageAt(strings.NewReader(log), time.Time{}, time.Time{}, 0, 100,
		LogTarget{At: at("2026-08-18 13:55:41")})
	if found.Line != 2 {
		t.Errorf("line = %d (%s), want 2", found.Line, found.Ts)
	}
}

func TestPageAtNoTimestamps(t *testing.T) {
	page, _, found := StructureLogPageAt(strings.NewReader("alpha\nbeta\n"), time.Time{}, time.Time{}, 0, 100,
		LogTarget{At: at("2026-01-02 10:00:00")})
	if found.Line != 0 || len(page) != 2 {
		t.Errorf("line %d, %d entries; want 0 and the ordinary page", found.Line, len(page))
	}
}

func TestFilterLinesNumbered(t *testing.T) {
	var out strings.Builder
	if err := FilterLinesNumbered(strings.NewReader(secondsLog(4)), &out,
		at("2026-01-02 10:00:02"), time.Time{}); err != nil {
		t.Fatal(err)
	}
	want := "3\t2026-01-02 10:00:02 event 2\n4\t2026-01-02 10:00:03 event 3\n"
	if out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
}
