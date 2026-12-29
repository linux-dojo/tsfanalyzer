package parser

import (
	"strings"
	"testing"
	"time"
)

// One line per GlobalProtect format either side of, and inside, 15:10-15:11.
var gpFilterFormats = map[string]func(clock string) string{
	"event":  func(c string) string { return "08/24/2026 " + c + ":123 [Info ]: event" },
	"trace":  func(c string) string { return "(P11496-T6520)Info (11298): 08/24/26 " + c + ":474 trace" },
	"portal": func(c string) string { return "(P11496-T14080)debug08/24/26 " + c + ":742 (152): portal" },
	"mac":    func(c string) string { return "P3094-T64395 08/24/2026 " + c + ":832 Debug(4036): mac" },
	"driver": func(c string) string { return "08/24/2026 " + c + ".455179[Info   318]: driver" },
}

func rawFiltered(t *testing.T, log string, from, to time.Time) string {
	t.Helper()
	var out strings.Builder
	if err := FilterLinesNumbered(strings.NewReader(log), &out, from, to); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// The raw view used to know none of these formats, so a range emptied it.
func TestTimeFilterGPRawMatchesTable(t *testing.T) {
	from, to := at("2026-08-24 15:10:00"), at("2026-08-24 15:11:00")
	for name, line := range gpFilterFormats {
		log := strings.Join([]string{
			line("15:09:59"), line("15:10:00"), "  continuation", line("15:10:30"), line("15:11:01"),
		}, "\r\n") + "\r\n"

		page, _ := StructureLogPage(strings.NewReader(log), from, to, 0, 100)
		if len(page) != 3 || page[0].Line != 2 || page[2].Line != 4 {
			t.Errorf("%s: table kept %+v, want lines 2-4", name, page)
		}
		want := "2\t" + line("15:10:00") + "\n3\t  continuation\n4\t" + line("15:10:30") + "\n"
		if got := rawFiltered(t, log, from, to); got != want {
			t.Errorf("%s: raw kept %q, want %q", name, got, want)
		}
	}
}

// A rotated log can open inside a dump longer than the sampled lines.
func TestTimeFilterGPLogOpeningMidDump(t *testing.T) {
	from, to := at("2026-08-24 15:10:00"), at("2026-08-24 15:11:00")
	for name, line := range gpFilterFormats {
		log := strings.Repeat("    <key>item</key>\n", logSniffLines+200) +
			line("15:09:00") + "\n" + line("15:10:30") + "\n" + line("15:12:00") + "\n"
		want := logSniffLines + 202

		page, st, found := StructureLogPageAt(strings.NewReader(log), from, to, 0, 100,
			LogTarget{At: at("2026-08-24 15:10:30")})
		if len(page) != 1 || page[0].Line != want || found.Line != want {
			t.Errorf("%s: %d entries, found line %d, want 1 and %d", name, len(page), found.Line, want)
		}
		if st.Timestamped != 3 || st.FileTotal != logSniffLines+203 {
			t.Errorf("%s: %d of %d timestamped", name, st.Timestamped, st.FileTotal)
		}
		if got := rawFiltered(t, log, from, to); !strings.HasSuffix(got, line("15:10:30")+"\n") || strings.Count(got, "\n") != 1 {
			t.Errorf("%s: raw kept %q", name, got)
		}
	}
}

// Two entries on one physical line: either being in range keeps the line.
func TestTimeFilterGPRawEmbeddedEntry(t *testing.T) {
	log := "08/24/2026 15:10:59:100 [Info ]: first08/24/2026 15:11:05:100 [Info ]: second\n"
	for _, from := range []string{"2026-08-24 15:10:59", "2026-08-24 15:11:05"} {
		if got := rawFiltered(t, log, at(from), at(from)); got != "1\t"+log {
			t.Errorf("from %s: raw kept %q", from, got)
		}
	}
}

// The other formats the table view knows filter the same way in raw.
func TestTimeFilterRawLooseFormats(t *testing.T) {
	log := "7400:C 24 Aug 2026 15:09:00.215 # a\n7400:C 24 Aug 2026 15:10:30.215 # b\n7400:C 24 Aug 2026 15:12:00.215 # c\n"
	got := rawFiltered(t, log, at("2026-08-24 15:10:00"), at("2026-08-24 15:11:00"))
	if got != "2\t7400:C 24 Aug 2026 15:10:30.215 # b\n" {
		t.Errorf("raw kept %q", got)
	}
}
