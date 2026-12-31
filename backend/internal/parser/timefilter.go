package parser

import (
	"bufio"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Timestamp formats seen in PAN-OS tech-support logs.
var (
	// 2026-06-09 10:15:02  /  2026/06/09 10:15:02  /  2026-06-09T10:15:02
	isoTsRe = regexp.MustCompile(`\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}`)
	// syslog style: "Jun  9 10:15:02" (no year)
	syslogTsRe = regexp.MustCompile(`(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2} \d{2}:\d{2}:\d{2}`)

	isoNormalizer = strings.NewReplacer("/", "-", "T", " ")
)

// extractTimestamp pulls the first recognizable timestamp out of a log line.
// refYear supplies the year for syslog-style timestamps that lack one.
func extractTimestamp(line string, refYear int) (time.Time, bool) {
	if m := isoTsRe.FindString(line); m != "" {
		if t, err := time.Parse("2006-01-02 15:04:05", isoNormalizer.Replace(m)); err == nil {
			return t, true
		}
	}
	if m := syslogTsRe.FindString(line); m != "" {
		if t, err := time.Parse("Jan _2 15:04:05", normalizeSyslogSpaces(m)); err == nil {
			return t.AddDate(refYear, 0, 0), true
		}
	}
	return time.Time{}, false
}

// normalizeSyslogSpaces collapses "Jun   9" to "Jun  9" so Go's _2 layout matches.
func normalizeSyslogSpaces(s string) string {
	for strings.Contains(s, "   ") {
		s = strings.ReplaceAll(s, "   ", "  ")
	}
	return s
}

// FilterLines copies log lines from r to w, keeping only lines whose
// timestamp falls within [from, to]. Zero bounds are open-ended. Lines
// without their own timestamp (stack traces, continuations) inherit the
// timestamp of the closest preceding timestamped line.
func FilterLines(r io.Reader, w io.Writer, from, to time.Time) error {
	return filterLines(r, w, from, to, false)
}

// FilterLinesNumbered is FilterLines with each line prefixed by its 1-based
// number in the source file and a tab.
func FilterLinesNumbered(r io.Reader, w io.Writer, from, to time.Time) error {
	return filterLines(r, w, from, to, true)
}

func filterLines(r io.Reader, w io.Writer, from, to time.Time, numbered bool) error {
	span, rest := newTimeSpan(r, from, to)
	sc := bufio.NewScanner(rest)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	bw := bufio.NewWriter(w)
	defer bw.Flush()

	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if span.keep(line) {
			if numbered {
				bw.WriteString(strconv.Itoa(n))
				bw.WriteByte('\t')
			}
			bw.WriteString(line)
			bw.WriteByte('\n')
		}
	}
	return sc.Err()
}

// timeSpan decides line by line whether a log is inside [from, to]. It carries
// the last timestamp forward, so it must be shown every line in order.
type timeSpan struct {
	from, to time.Time
	gp       bool
	gpState  gpScanState
	yearHint int
	last     time.Time
	haveTs   bool
}

// newTimeSpan samples the start of r to detect its format, and returns a
// reader that still yields the whole of it.
func newTimeSpan(r io.Reader, from, to time.Time) (*timeSpan, io.Reader) {
	// the same format detection and timestamp parsing as the table view
	head, rest := headLines(r, logSniffLines)
	yearHint := looseYearHint(head)
	if yearHint == 0 {
		yearHint = from.Year()
	}
	if yearHint <= 1 {
		yearHint = time.Now().UTC().Year()
	}
	return &timeSpan{from: from, to: to, gp: looksLikeGPLog(head), yearHint: yearHint}, rest
}

func (s *timeSpan) inRange() bool {
	if !s.haveTs {
		// content before any timestamp: keep only when no lower bound
		return s.from.IsZero()
	}
	return (s.from.IsZero() || !s.last.Before(s.from)) && (s.to.IsZero() || !s.last.After(s.to))
}

func (s *timeSpan) keep(line string) bool {
	if !s.gp {
		if t, ok := lineTime(line, &s.yearHint); ok {
			s.last, s.haveTs = t, true
		}
		return s.inRange()
	}
	// one physical line can hold several entries; any in range keeps it
	keep := false
	for _, part := range splitGPEmbedded(strings.TrimRight(line, "\r")) {
		s.gpState.add(nil, part, time.Time{}, time.Time{})
		s.last, s.haveTs = s.gpState.cur, s.gpState.haveTime
		keep = keep || s.inRange()
	}
	return keep
}
