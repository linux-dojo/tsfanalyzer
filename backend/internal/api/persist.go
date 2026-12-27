package api

import (
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"pan-ts-analyzer/internal/store"
)

// What survives a restart, and what does not.
//
// Parsed data lives in memory and is lost with the process. That used to take
// the file list with it: the archives stayed on the volume, unreachable and
// undeletable, and anything keyed by file ID was orphaned. Two small JSON
// files beside each archive fix that without a database:
//
//	<id>.tgz.meta.json       the registry record
//	<id>.tgz.bookmarks.json  bookmarked log lines and their notes
//
// A restored file is listed as "uploaded" and parsed again only when somebody
// opens it. Parsing everything at startup would load every archive's data into
// a memory-limited container at once, and a restart caused by running out of
// memory would then cause the next one.

const (
	maxBookmarks       = 5000
	maxBookmarkBody    = 256 << 10
	maxBookmarkPath    = 2048
	maxBookmarkText    = 2000 // runes; the line itself is still in the archive
	maxBookmarkNoteLen = 10000
)

var fileIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

func metaPath(storagePath string) string      { return storagePath + ".meta.json" }
func bookmarksPath(storagePath string) string { return storagePath + ".bookmarks.json" }

// Bookmark is one log line worth returning to. Path and Line identify it.
type Bookmark struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Ts   string `json:"ts,omitempty"`
	Text string `json:"text,omitempty"`
	Note string `json:"note,omitempty"`
}

// writeJSONFile replaces path atomically, so a crash mid-write leaves the old
// contents rather than half of the new ones.
func writeJSONFile(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// saveMeta writes the registry record beside its archive. A file deleted in
// the meantime — a parse can outlive it — is left deleted.
func (s *Server) saveMeta(id string) {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	rec, err := s.store.Get(id)
	if err != nil {
		return
	}
	if err := writeJSONFile(metaPath(rec.StoragePath), rec); err != nil {
		log.Printf("save record %s: %v (it will not be listed after a restart)", id, err)
	}
}

// restoreFiles re-registers the archives a previous run left on the volume.
func (s *Server) restoreFiles() {
	archives, err := filepath.Glob(filepath.Join(s.uploadDir, "*.tgz"))
	if err != nil {
		return
	}
	restored, unknown := 0, 0
	for _, dst := range archives {
		id := strings.TrimSuffix(filepath.Base(dst), ".tgz")
		if !fileIDRe.MatchString(id) {
			continue
		}
		b, err := os.ReadFile(metaPath(dst))
		if errors.Is(err, fs.ErrNotExist) {
			unknown++ // uploaded before records were kept
			continue
		}
		var rec store.TechSupportFile
		if err == nil {
			err = json.Unmarshal(b, &rec)
		}
		if err != nil {
			log.Printf("restore %s: %v", id, err)
			continue
		}
		// the file name is authoritative, not what the record claims
		rec.ID, rec.StoragePath = id, dst
		if rec.Status != "failed" {
			rec.Status, rec.Error = "uploaded", ""
		}
		if err := s.store.Create(rec); err == nil {
			restored++
		}
	}
	if restored > 0 {
		log.Printf("restored %d file(s) from a previous run", restored)
	}
	if unknown > 0 {
		log.Printf("%d archive(s) in %s have no saved record and are not listed", unknown, s.uploadDir)
	}
}

// handleParse starts parsing a restored file. Any other state is reported
// back unchanged, so asking twice does not parse twice.
func (s *Server) handleParse(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.diskMu.Lock()
	rec, err := s.store.Get(id)
	start := err == nil && rec.Status == "uploaded"
	if start {
		rec.Status = "parsing"
		err = s.store.SetStatus(id, rec.Status, "")
	}
	s.diskMu.Unlock()
	if err != nil {
		httpError(w, http.StatusNotFound, "file not found")
		return
	}
	if start {
		go s.parseArchive(rec)
	}
	writeJSON(w, http.StatusOK, rec)
}

/* ---------- bookmarks ---------- */

func readBookmarks(path string) ([]Bookmark, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return []Bookmark{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Bookmark{}
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// withBookmarks loads a file's bookmarks, lets change edit them, saves the
// result and responds with the full list. A nil change only reads. A list that
// cannot be read is never written over: the notes in it are the user's work.
func (s *Server) withBookmarks(w http.ResponseWriter, id string, change func([]Bookmark) ([]Bookmark, string)) {
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	rec, err := s.store.Get(id)
	if err != nil {
		httpError(w, http.StatusNotFound, "file not found")
		return
	}
	path := bookmarksPath(rec.StoragePath)
	list, err := readBookmarks(path)
	if err != nil {
		log.Printf("bookmarks %s: %v", id, err)
		httpError(w, http.StatusInternalServerError, "could not read the saved bookmarks")
		return
	}
	if change != nil {
		next, problem := change(list)
		if problem != "" {
			httpError(w, http.StatusBadRequest, problem)
			return
		}
		if err := writeJSONFile(path, next); err != nil {
			log.Printf("bookmarks %s: %v", id, err)
			httpError(w, http.StatusInternalServerError, "could not save the bookmark")
			return
		}
		list = next
	}
	writeJSON(w, http.StatusOK, map[string]any{"bookmarks": list})
}

func (s *Server) handleBookmarks(w http.ResponseWriter, r *http.Request) {
	s.withBookmarks(w, r.PathValue("id"), nil)
}

// handlePutBookmark adds a bookmark, or replaces the one already on that line.
func (s *Server) handlePutBookmark(w http.ResponseWriter, r *http.Request) {
	var b Bookmark
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBookmarkBody)).Decode(&b); err != nil {
		httpError(w, http.StatusBadRequest, "expected a JSON bookmark")
		return
	}
	switch {
	case b.Path == "" || len(b.Path) > maxBookmarkPath || b.Line < 1:
		httpError(w, http.StatusBadRequest, "a bookmark needs a file path and a line number")
		return
	case utf8.RuneCountInString(b.Note) > maxBookmarkNoteLen:
		httpError(w, http.StatusBadRequest, "the note is too long")
		return
	case len(b.Ts) > 64:
		httpError(w, http.StatusBadRequest, "bad timestamp")
		return
	}
	if rs := []rune(b.Text); len(rs) > maxBookmarkText {
		b.Text = string(rs[:maxBookmarkText])
	}
	s.withBookmarks(w, r.PathValue("id"), func(list []Bookmark) ([]Bookmark, string) {
		for i := range list {
			if list[i].Path == b.Path && list[i].Line == b.Line {
				list[i] = b
				return list, ""
			}
		}
		if len(list) >= maxBookmarks {
			return nil, "this file already has the maximum number of bookmarks"
		}
		list = append(list, b)
		sort.Slice(list, func(i, j int) bool {
			if list[i].Path != list[j].Path {
				return list[i].Path < list[j].Path
			}
			return list[i].Line < list[j].Line
		})
		return list, ""
	})
}

func (s *Server) handleDeleteBookmark(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	line, err := strconv.Atoi(r.URL.Query().Get("line"))
	if path == "" || err != nil {
		httpError(w, http.StatusBadRequest, "expected ?path= and ?line=")
		return
	}
	s.withBookmarks(w, r.PathValue("id"), func(list []Bookmark) ([]Bookmark, string) {
		kept := []Bookmark{}
		for _, b := range list {
			if b.Path != path || b.Line != line {
				kept = append(kept, b)
			}
		}
		return kept, ""
	})
}
