package parser

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"regexp"
	"time"
)

const (
	partialTime = "the search ran out of time"
	partialLine = "a line in this file is too long to search past"
)

// maxLogLine is the scanner limit shared by the log parsers.
const maxLogLine = 4 * 1024 * 1024

// maxMatchLines bounds the line numbers returned for one file. Only the list
// is bounded; the count stays exact.
const maxMatchLines = 100000

// LineMatches says where a query matches in one file.
//
// The archive search returns text and context with every hit, so it has to
// stop after a few hundred per file. Stepping through one open log needs only
// the line numbers, which are cheap enough to give in full.
type LineMatches struct {
	// Lines are file line numbers. One repeats if two table rows share it.
	Lines []int `json:"lines"`
	Total int   `json:"total"`
	// Partial says why the scan stopped before the end of the file, in which
	// case Total counts only what was read. Empty means the whole file.
	Partial string `json:"partial,omitempty"`
}

func (m *LineMatches) add(line int) {
	m.Total++
	if len(m.Lines) < maxMatchLines {
		m.Lines = append(m.Lines, line)
	}
}

// OpenEntry returns one archive member's text, from the index's uncompressed
// copy when there is one and from the archive otherwise. idx may be nil.
func OpenEntry(idx *SearchIndex, arch io.ReadSeeker, path string) (io.Reader, func(), error) {
	if idx != nil {
		for _, f := range idx.Files {
			if f.Path != path {
				continue
			}
			blob, err := os.Open(idx.BlobPath)
			if err != nil {
				break // the cache is gone: read the archive instead
			}
			return io.NewSectionReader(blob, f.Off, f.Size), func() { blob.Close() }, nil
		}
	}
	r, err := EntryReader(arch, path)
	return r, func() {}, err
}

// MatchLines finds every line of r that matches the query and lies within
// [from, to], judged the same way as the raw view's time filter. Context flags
// are ignored: context lines are not matches.
func MatchLines(ctx context.Context, r io.Reader, query string, from, to time.Time) (*LineMatches, error) {
	res := &LineMatches{Lines: []int{}}
	q := ParseSearchQuery(query)
	if q.Empty {
		return res, nil
	}
	var span *timeSpan
	if !from.IsZero() || !to.IsZero() {
		span, r = newTimeSpan(r, from, to)
	}

	gate := []byte(q.Tri.gate())
	var scratch []byte
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxLogLine)
	for n := 1; ; n++ {
		if n%deadlineCheckLines == 1 && ctx.Err() != nil {
			res.Partial = partialTime
			return res, nil
		}
		if !sc.Scan() {
			break
		}
		raw := sc.Bytes()
		// every line has to pass through the span, matching or not: lines
		// without a timestamp take theirs from the ones before
		if span != nil && !span.keep(string(raw)) {
			continue
		}
		if len(gate) > 0 {
			scratch = foldLine(scratch[:0], raw)
			if !bytes.Contains(scratch, gate) {
				continue
			}
		}
		line := string(raw)
		if !q.Match(line) || !q.Filter.Keep(line) {
			continue
		}
		res.add(n)
	}
	if err := sc.Err(); errors.Is(err, bufio.ErrTooLong) {
		res.Partial = partialLine
	} else if err != nil {
		return nil, err
	}
	return res, nil
}

// MatchRows is MatchLines for the table view: it matches the rows the viewer
// shows rather than the raw text. The two differ, because a continuation line
// has a row with the timestamp and label of the entry it belongs to.
//
// wholeRegex says the query is a single /pattern/ typed in regex mode. Like
// parseLineQuery in the viewer, that is also tried against the message alone,
// with and without its process tag, so that ^ finds the start of the text.
func MatchRows(ctx context.Context, r io.Reader, query string, wholeRegex bool, from, to time.Time) (*LineMatches, error) {
	res := &LineMatches{Lines: []int{}}
	q := ParseSearchQuery(query)
	if q.Empty {
		return res, nil
	}
	watch := &scanWatch{ctx: ctx, r: r}
	rows, _, _ := StructureLogPageAt(watch, from, to, 0, 0, LogTarget{})
	switch {
	case ctx.Err() != nil:
		res.Partial = partialTime
	case watch.err != nil:
		return nil, watch.err
	case watch.tooLong:
		res.Partial = partialLine
	}
	for i, e := range rows {
		if i%deadlineCheckLines == 0 && ctx.Err() != nil {
			res.Partial = partialTime
			break
		}
		line := e.Ts + " " + e.Label + " " + e.Msg
		hit := q.Match(line)
		if !hit && wholeRegex {
			hit = q.Match(e.Msg) || q.Match(ptTagRe.ReplaceAllString(e.Msg, ""))
		}
		if hit && q.Filter.Keep(line) {
			res.add(e.Line)
		}
	}
	return res, nil
}

// ptTagRe is PT_TAG_RE in the viewer's query.ts.
var ptTagRe = regexp.MustCompile(`^\s*P\s*\d+\s*-\s*T\s*\d+\s+`)

// scanWatch notices what makes the log parsers stop early, which they do
// without saying so: a read error, a deadline, or a line over their limit.
type scanWatch struct {
	ctx     context.Context
	r       io.Reader
	run     int // bytes since the last newline
	tooLong bool
	err     error
}

func (s *scanWatch) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := s.r.Read(p)
	for b := p[:n]; len(b) > 0; {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			s.run += len(b)
			s.tooLong = s.tooLong || s.run >= maxLogLine
			break
		}
		s.tooLong = s.tooLong || s.run+i >= maxLogLine
		s.run = 0
		b = b[i+1:]
	}
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}
