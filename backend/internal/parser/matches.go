package parser

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"
)

// maxMatchLines bounds the line numbers returned for one file. Only the list
// is bounded; the count stays exact.
const maxMatchLines = 100000

// LineMatches says where a query matches in one file.
//
// The archive search returns text and context with every hit, so it has to
// stop after a few hundred per file. Stepping through one open log needs only
// the line numbers, which are cheap enough to give in full.
type LineMatches struct {
	Lines []int `json:"lines"`
	Total int   `json:"total"`
	// Partial says why the scan stopped before the end of the file, in which
	// case Total counts only what was read. Empty means the whole file.
	Partial string `json:"partial,omitempty"`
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
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for n := 1; ; n++ {
		if n%deadlineCheckLines == 1 && ctx.Err() != nil {
			res.Partial = "the search ran out of time"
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
		res.Total++
		if len(res.Lines) < maxMatchLines {
			res.Lines = append(res.Lines, n)
		}
	}
	if err := sc.Err(); errors.Is(err, bufio.ErrTooLong) {
		res.Partial = "a line in this file is too long to search past"
	} else if err != nil {
		return nil, err
	}
	return res, nil
}
