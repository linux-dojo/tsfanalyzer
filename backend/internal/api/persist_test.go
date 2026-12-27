package api

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pan-ts-analyzer/internal/store"
)

func do(srv *Server, method, url, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(method, url, strings.NewReader(body)))
	return rec
}

func uploadAndParse(t *testing.T, srv *Server) string {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "case-1234.tgz")
	fw.Write(buildTechSupportTgz(t))
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/files", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var f store.TechSupportFile
	json.Unmarshal(rec.Body.Bytes(), &f)
	waitParsed(t, srv, f.ID)
	return f.ID
}

func waitParsed(t *testing.T, srv *Server, id string) store.TechSupportFile {
	t.Helper()
	for i := 0; i < 500; i++ {
		f, err := srv.store.Get(id)
		if err == nil && f.Status == "parsed" {
			// the slot is released once the record has been written
			srv.parseSlot <- struct{}{}
			<-srv.parseSlot
			return f
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s was not parsed", id)
	return store.TechSupportFile{}
}

func TestFilesAndBookmarksSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	first := NewServer(store.NewMemory(), dir)
	id := uploadAndParse(t, first)
	base := "/api/v1/files/" + id
	if rec := do(first, "PUT", base+"/bookmarks", `{"path":"a.log","line":7,"note":"first failure"}`); rec.Code != 200 {
		t.Fatalf("put: %d %s", rec.Code, rec.Body)
	}

	second := NewServer(store.NewMemory(), dir)
	f, err := second.store.Get(id)
	if err != nil {
		t.Fatal("the file was not restored")
	}
	if f.Filename != "case-1234.tgz" || f.Status != "uploaded" || f.Kind != "firewall" {
		t.Errorf("restored as %+v", f)
	}
	if rec := do(second, "GET", base+"/bookmarks", ""); !strings.Contains(rec.Body.String(), "first failure") {
		t.Errorf("bookmarks after restart: %s", rec.Body)
	}
	if rec := do(second, "GET", base+"/system-info", ""); rec.Code != 404 {
		t.Errorf("a restored file should not be parsed until asked, got %d", rec.Code)
	}
	if rec := do(second, "POST", base+"/parse", ""); rec.Code != 200 {
		t.Fatalf("parse: %d", rec.Code)
	}
	waitParsed(t, second, id)
	if rec := do(second, "GET", base+"/system-info", ""); rec.Code != 200 {
		t.Errorf("system info after re-parse: %d", rec.Code)
	}
}

func TestDeleteRemovesEverythingOnDisk(t *testing.T) {
	dir := t.TempDir()
	srv := NewServer(store.NewMemory(), dir)
	id := uploadAndParse(t, srv)
	do(srv, "PUT", "/api/v1/files/"+id+"/bookmarks", `{"path":"a.log","line":1}`)
	if rec := do(srv, "DELETE", "/api/v1/files/"+id, ""); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	srv.saveMeta(id) // a parse finishing late must not bring it back
	left, _ := os.ReadDir(dir)
	for _, e := range left {
		t.Errorf("left behind: %s", e.Name())
	}
}

func TestBookmarkLifecycle(t *testing.T) {
	srv := newTestServer(t)
	id := uploadAndParse(t, srv)
	url := "/api/v1/files/" + id + "/bookmarks"
	list := func(rec *httptest.ResponseRecorder) []Bookmark {
		var d struct{ Bookmarks []Bookmark }
		json.Unmarshal(rec.Body.Bytes(), &d)
		return d.Bookmarks
	}
	if rec := do(srv, "GET", url, ""); strings.TrimSpace(rec.Body.String()) != `{"bookmarks":[]}` {
		t.Errorf("empty list: %s", rec.Body)
	}
	do(srv, "PUT", url, `{"path":"b.log","line":2}`)
	do(srv, "PUT", url, `{"path":"a.log","line":9}`)
	got := list(do(srv, "PUT", url, `{"path":"b.log","line":2,"note":"edited"}`))
	if len(got) != 2 || got[0].Path != "a.log" || got[1].Note != "edited" {
		t.Errorf("after edit: %+v", got)
	}
	got = list(do(srv, "DELETE", url+"?path=a.log&line=9", ""))
	if len(got) != 1 || got[0].Path != "b.log" {
		t.Errorf("after delete: %+v", got)
	}
	for _, bad := range []string{`nope`, `{"line":3}`, `{"path":"a.log"}`,
		`{"path":"a.log","line":1,"note":"` + strings.Repeat("x", maxBookmarkNoteLen+1) + `"}`,
		`{"path":"a.log","line":1,"text":"` + strings.Repeat("x", maxBookmarkBody) + `"}`} {
		if rec := do(srv, "PUT", url, bad); rec.Code != 400 {
			t.Errorf("%.40s: got %d, want 400", bad, rec.Code)
		}
	}
	if rec := do(srv, "GET", "/api/v1/files/nope/bookmarks", ""); rec.Code != 404 {
		t.Errorf("unknown file: %d", rec.Code)
	}
}

// Notes that cannot be read must not be replaced by an empty list.
func TestUnreadableBookmarksAreNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	srv := NewServer(store.NewMemory(), dir)
	id := uploadAndParse(t, srv)
	p := bookmarksPath(filepath.Join(dir, id+".tgz"))
	os.WriteFile(p, []byte(`[{"path":`), 0o600)
	if rec := do(srv, "PUT", "/api/v1/files/"+id+"/bookmarks", `{"path":"a.log","line":1}`); rec.Code != 500 {
		t.Errorf("got %d, want 500", rec.Code)
	}
	if b, _ := os.ReadFile(p); string(b) != `[{"path":` {
		t.Errorf("file was rewritten: %s", b)
	}
}

func TestContentLocatesALine(t *testing.T) {
	srv := newTestServer(t)
	id := uploadAndParse(t, srv)
	rec := do(srv, "GET", "/api/v1/files/"+id+"/content?path=tmp/cli/techsupport.txt&format=structured&line=4", "")
	if !strings.Contains(rec.Body.String(), `"target_line":4`) {
		t.Errorf("got %s", rec.Body)
	}
	rec = do(srv, "GET", "/api/v1/files/"+id+"/content?path=tmp/cli/techsupport.txt&format=structured&at=noon", "")
	if rec.Code != 400 {
		t.Errorf("bad time: %d", rec.Code)
	}
}
