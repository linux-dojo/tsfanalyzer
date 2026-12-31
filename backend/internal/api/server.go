package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"pan-ts-analyzer/internal/parser"
	"pan-ts-analyzer/internal/store"
)

const maxUploadBytes = 512 << 20 // 512 MiB

// searchDeadline bounds one search. Well under the proxy's own timeout, so a
// slow query returns partial results the UI can explain rather than a 504.
const searchDeadline = 20 * time.Second

// searchBlobPath is where the uncompressed text of an archive is cached for
// searching: beside the archive, so it is removed with it.
func searchBlobPath(storagePath string) string { return storagePath + ".sblob" }

type Server struct {
	store     store.Store
	uploadDir string
	mux       *http.ServeMux

	// Parsing one archive peaks at hundreds of megabytes, so archives are
	// parsed one at a time. Uploading several at once previously multiplied
	// that peak and got the container OOM-killed.
	parseSlot chan struct{}

	// Config trees are rebuilt per request rather than retained (see
	// parser.ConfigDoc); this caches the most recent one so clicking around
	// the Config tab doesn't re-parse tens of megabytes each time.
	cfgMu    sync.Mutex
	cfgID    string
	cfgTree  *parser.ConfigNode

	// diskMu serialises the JSON files kept beside each archive (persist.go).
	diskMu sync.Mutex
}

func NewServer(st store.Store, uploadDir string) *Server {
	s := &Server{
		store:     st,
		uploadDir: uploadDir,
		mux:       http.NewServeMux(),
		parseSlot: make(chan struct{}, 1),
	}
	// Parsed data is in memory, so the indexes these blobs belong to do not
	// survive a restart. Clear them out rather than let each
	// restart leave a few gigabytes behind.
	if stale, err := filepath.Glob(filepath.Join(uploadDir, "*.sblob")); err == nil {
		for _, p := range stale {
			if os.Remove(p) == nil {
				log.Printf("removed stale search blob %s", filepath.Base(p))
			}
		}
	}
	s.restoreFiles()
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/files", s.handleUpload)
	s.mux.HandleFunc("GET /api/v1/files", s.handleList)
	s.mux.HandleFunc("GET /api/v1/files/{id}", s.handleGet)
	s.mux.HandleFunc("GET /api/v1/files/{id}/system-info", s.handleSystemInfo)
	s.mux.HandleFunc("GET /api/v1/files/{id}/archive", s.handleArchive)
	s.mux.HandleFunc("GET /api/v1/files/{id}/config", s.handleConfig)
	s.mux.HandleFunc("GET /api/v1/files/{id}/anomalies", s.handleAnomalies)
	s.mux.HandleFunc("GET /api/v1/files/{id}/memory", s.handleMemory)
	s.mux.HandleFunc("GET /api/v1/files/{id}/app-stats", s.handleAppStats)
	s.mux.HandleFunc("GET /api/v1/files/{id}/licenses", s.handleLicenses)
	s.mux.HandleFunc("GET /api/v1/files/{id}/gp", s.handleGP)
	s.mux.HandleFunc("GET /api/v1/files/{id}/content", s.handleContent)
	s.mux.HandleFunc("GET /api/v1/files/{id}/search", s.handleSearch)
	s.mux.HandleFunc("GET /api/v1/files/{id}/matches", s.handleMatches)
	s.mux.HandleFunc("GET /api/v1/files/{id}/counters", s.handleCounters)
	s.mux.HandleFunc("GET /api/v1/files/{id}/counters/data", s.handleCounterData)
	s.mux.HandleFunc("DELETE /api/v1/files/{id}", s.handleDelete)
	s.mux.HandleFunc("POST /api/v1/files/{id}/parse", s.handleParse)
	s.mux.HandleFunc("GET /api/v1/files/{id}/bookmarks", s.handleBookmarks)
	s.mux.HandleFunc("PUT /api/v1/files/{id}/bookmarks", s.handlePutBookmark)
	s.mux.HandleFunc("DELETE /api/v1/files/{id}/bookmarks", s.handleDeleteBookmark)
	return s
}

// allowedOrigin is the single cross-origin caller permitted to read the API,
// taken from CORS_ALLOW_ORIGIN. Empty — the default — sends no CORS headers at
// all, which is what the supported deployments need.
//
// # Why this is not "*" any more
//
// It used to be. Every response carried Access-Control-Allow-Origin: *, which
// is the one header that switches OFF the browser's same-origin protection.
// Combined with the fact that this API has no authentication, that meant:
//
//	any web page the user happened to visit, while the tool was running on
//	their machine, could fetch http://localhost:8081/api/v1/files, enumerate
//	every tech-support archive they had uploaded, read the full text of every
//	file inside them — running configs, addressing, serial numbers, usernames,
//	pre-shared keys — and DELETE them. Silently, with no interaction beyond
//	loading the page.
//
// Without the wildcard the browser still issues such a request but refuses to
// hand the response back to the calling script, which is precisely the
// protection being given away.
//
// Neither supported deployment needs CORS:
//
//	production   nginx serves the SPA and proxies /api/ — same origin.
//	development  Vite's dev-server proxy forwards /api — also same origin.
//
// So the header is opt-in for anyone with a genuinely split deployment, and
// it is a single concrete origin, never a wildcard.
var allowedOrigin = os.Getenv("CORS_ALLOW_ORIGIN")

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if allowedOrigin != "" {
		// Vary matters even for one fixed origin: a shared cache must not
		// serve a response minted for the allowed origin to a different one.
		w.Header().Add("Vary", "Origin")
		if r.Header.Get("Origin") == allowedOrigin {
			w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		}
	}

	// Cheap, universally applicable hardening: this API returns JSON and
	// plain text and is never a legitimate frame or script source.
	//
	// Set before any early return, so a rejected request carries them too — a
	// 403 body is still a response a browser will process.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	// A page cannot set the Host header from script, so requiring a local or
	// configured Host defeats DNS rebinding — the attack that remains once the
	// wildcard above is gone, where a hostile name resolves to 127.0.0.1 and
	// the request becomes same-origin from the browser's point of view.
	if !hostAllowed(r.Host) {
		httpError(w, http.StatusForbidden,
			"request Host not allowed; set ALLOWED_HOSTS if this deployment is reached by another name")
		return
	}

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// extraHosts are additional Host values accepted, from ALLOWED_HOSTS
// (comma separated). "*" disables the check for deployments behind a proxy
// that rewrites Host.
var extraHosts = strings.Split(os.Getenv("ALLOWED_HOSTS"), ",")

// hostAllowed reports whether a request's Host header is one this server
// should answer. The container service name "api" is allowed because that is
// how nginx reaches it on the compose network.
func hostAllowed(host string) bool {
	// SplitHostPort rather than a hand-rolled split on the last colon: an IPv6
	// literal is full of colons, and getting that wrong would either reject a
	// legitimate [::1] or accept a name that merely contains one.
	h := host
	if hostOnly, _, err := net.SplitHostPort(host); err == nil {
		h = hostOnly
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	switch h {
	case "", "localhost", "127.0.0.1", "::1", "api", "frontend":
		return true
	}
	for _, e := range extraHosts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "*" {
			return true
		}
		if e != "" && e == h {
			return true
		}
	}
	// A bare IP literal is not a rebinding target: rebinding needs a NAME
	// whose resolution the attacker controls.
	if net.ParseIP(h) != nil {
		return true
	}
	return false
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	file, header, err := r.FormFile("file")
	if err != nil {
		httpError(w, http.StatusBadRequest, "expected multipart field 'file'")
		return
	}
	defer file.Close()

	// A firewall tech-support file is a gzipped tar; a GlobalProtect agent
	// collection is a .zip on Windows. Both are accepted, and a zip is
	// converted below so the rest of the pipeline sees one container format.
	lower := strings.ToLower(header.Filename)
	if !strings.HasSuffix(lower, ".tgz") && !strings.HasSuffix(lower, ".tar.gz") &&
		!strings.HasSuffix(lower, ".zip") {
		httpError(w, http.StatusUnsupportedMediaType,
			"only .tgz / .tar.gz tech-support files and .zip GlobalProtect log bundles are accepted")
		return
	}

	id := newID()
	dst := filepath.Join(s.uploadDir, id+".tgz")
	out, err := os.Create(dst)
	if err != nil {
		log.Printf("upload: create %s: %v", dst, err)
		httpError(w, http.StatusInternalServerError, "could not store file: "+err.Error())
		return
	}
	defer out.Close()

	size, err := io.Copy(out, file)
	if err != nil {
		log.Printf("upload: write %s: %v", dst, err)
		os.Remove(dst)
		httpError(w, http.StatusInternalServerError, "could not store file: "+err.Error())
		return
	}
	out.Close() // the conversion below reopens it, and Windows-made zips need it closed

	// Normalise a zip into the gzipped tar everything downstream expects. The
	// magic bytes decide, not the extension, so a mislabelled file still works.
	if parser.LooksLikeZip(dst) {
		conv := dst + ".conv"
		if cerr := parser.ConvertZipToTgz(dst, conv); cerr != nil {
			os.Remove(conv)
			os.Remove(dst)
			log.Printf("upload: convert zip %s: %v", dst, cerr)
			httpError(w, http.StatusBadRequest, "could not read the .zip archive: "+cerr.Error())
			return
		}
		if rerr := os.Rename(conv, dst); rerr != nil {
			os.Remove(conv)
			os.Remove(dst)
			httpError(w, http.StatusInternalServerError, "could not store converted archive")
			return
		}
		if fi, serr := os.Stat(dst); serr == nil {
			log.Printf("upload: converted zip to tar.gz (%d -> %d bytes)", size, fi.Size())
		}
	}

	rec := store.TechSupportFile{
		ID:          id,
		Filename:    filepath.Base(header.Filename),
		SizeBytes:   size,
		Status:      "parsing",
		UploadedAt:  time.Now().UTC(),
		StoragePath: dst,
	}
	if err := s.store.Create(rec); err != nil {
		httpError(w, http.StatusInternalServerError, "could not register file")
		return
	}
	s.saveMeta(id)
	log.Printf("uploaded %s (%d bytes) as %s", rec.Filename, size, id)

	// Parse in the background; clients poll the list/status endpoints.
	// (Phase 3 moves this into the dedicated worker via the job queue.)
	go s.parseArchive(rec)
	writeJSON(w, http.StatusCreated, rec)
}

// parseArchive runs the extractors over a stored .tgz and returns the new status.
// The archive index is mandatory; system info is best-effort (some archives
// may lack a CLI dump, the file is still browsable).
func (s *Server) parseArchive(rec store.TechSupportFile) string {
	// one archive at a time: peak memory is per-parse, not per-request
	s.parseSlot <- struct{}{}
	defer func() { <-s.parseSlot }()

	status := "parsed"
	errMsg := ""
	kind := parser.KindUnknown

	// pass 1: index every file in the archive, and classify it from that same
	// listing — a GlobalProtect agent collection has none of the firewall's
	// counters, config or CLI dump, so most of the passes below do not apply
	// to it and would only waste time.
	f, err := os.Open(rec.StoragePath)
	if err != nil {
		status, errMsg = "failed", "open stored archive: "+err.Error()
	} else {
		idx, ierr := parser.IndexArchive(f)
		f.Close()
		switch {
		case ierr != nil:
			status, errMsg = "failed", "read archive: "+ierr.Error()
		case len(idx) == 0:
			status, errMsg = "failed", "archive contains no files (is this a tech-support .tgz?)"
		default:
			if err := s.store.SaveArchiveIndex(rec.ID, idx); err != nil {
				status, errMsg = "failed", "save index: "+err.Error()
			} else {
				det := parser.DetectKind(idx)
				kind = det.Kind
				_ = s.store.SetKind(rec.ID, det.Kind, det.Markers)
				log.Printf("parse %s: indexed %d files, identified as %s (%d firewall / %d gp markers)",
					rec.ID, len(idx), det.Kind, det.FirewallHits, det.GPHits)
			}
		}
	}

	// Everything from here that reads PAN-OS-only material is skipped for an
	// endpoint collection. The archive index and the search index above apply
	// to both, so browsing and searching work for either kind.
	firewall := kind == parser.KindFirewall || kind == parser.KindUnknown

	// pass 1b: the search index. Doing this here means every later search is
	// a read from an uncompressed blob over a handful of candidate files,
	// instead of inflating the whole archive per query.
	if status == "parsed" {
		fs, err := os.Open(rec.StoragePath)
		if err == nil {
			sidx, serr := parser.BuildSearchIndex(fs, searchBlobPath(rec.StoragePath))
			fs.Close()
			if serr != nil {
				log.Printf("parse %s: search index: %v (search falls back to scanning)", rec.ID, serr)
			} else {
				_ = s.store.SaveSearchIndex(rec.ID, sidx)
				log.Printf("parse %s: search index over %d files, %d MB of text, %d trigrams, %d postings",
					rec.ID, len(sidx.Files), sidx.BlobBytes>>20, sidx.Trigrams, sidx.Postings)
			}
		}
	}

	// pass 1c: GlobalProtect agent collection — the endpoint overview and the
	// connection narrative. Cheap: these files are small compared with a
	// tech-support archive.
	if status == "parsed" && kind == parser.KindGPAgent {
		rep := store.GPReport{Timeline: []parser.GPEvent{}}
		if fg, gerr := os.Open(rec.StoragePath); gerr == nil {
			if ov, oerr := parser.ExtractGPOverview(fg); oerr == nil {
				rep.Overview = ov
			} else {
				log.Printf("parse %s: gp overview: %v", rec.ID, oerr)
			}
			fg.Close()
		}
		if fg, gerr := os.Open(rec.StoragePath); gerr == nil {
			if tl, terr := parser.ExtractGPTimeline(fg, 20000); terr == nil {
				rep.Timeline = tl
			} else {
				log.Printf("parse %s: gp timeline: %v", rec.ID, terr)
			}
			fg.Close()
		}
		if fg, gerr := os.Open(rec.StoragePath); gerr == nil {
			// The timeline comes from PanGPS.log's own state machine, not the
			// event log: the event log is a summary and does not record every
			// attempt, so a whole connection could happen and never appear.
			if at, aerr := parser.ExtractGPStateAttempts(fg); aerr == nil {
				rep.Attempts = at
			} else {
				log.Printf("parse %s: gp attempts: %v", rec.ID, aerr)
			}
			fg.Close()
		}
		if fg, gerr := os.Open(rec.StoragePath); gerr == nil {
			if gw, werr := parser.ExtractGPGateways(fg); werr == nil {
				rep.Gateways = gw
			} else {
				log.Printf("parse %s: gp gateways: %v", rec.ID, werr)
			}
			fg.Close()
		}
		if fg, gerr := os.Open(rec.StoragePath); gerr == nil {
			if ps, perr := parser.ExtractGPPortals(fg); perr == nil {
				rep.Portals = ps
			} else {
				log.Printf("parse %s: gp portals: %v", rec.ID, perr)
			}
			fg.Close()
		}
		if fg, gerr := os.Open(rec.StoragePath); gerr == nil {
			if fx, ferr := parser.ExtractGPFacts(fg); ferr == nil {
				rep.Facts = fx
			} else {
				log.Printf("parse %s: gp facts: %v", rec.ID, ferr)
			}
			fg.Close()
		}
		if fg, gerr := os.Open(rec.StoragePath); gerr == nil {
			if h, herr := parser.ExtractHIPReport(fg); herr == nil {
				rep.HIP = h
			} else {
				log.Printf("parse %s: hip report: %v", rec.ID, herr)
			}
			fg.Close()
		}
		// the portal selector filters these by address, so they must agree
		rep.Portals = parser.ReconcileGPPortals(rep.Portals, rep.Attempts, rep.Gateways)
		// derived from the attempts, so the Authentication and Connection views
		// can never disagree
		rep.Auth = parser.GPAuthEvents(rep.Attempts)
		_ = s.store.SaveGP(rec.ID, rep)
		connected := 0
		for _, a := range rep.Attempts {
			if a.Outcome == "connected" {
				connected++
			}
		}
		log.Printf("parse %s: globalprotect agent bundle (%d events, %d attempts, %d connected)",
			rec.ID, len(rep.Timeline), len(rep.Attempts), connected)
	}

	// pass 2: system info block (best-effort — file stays browsable without it)
	if status == "parsed" && firewall {
		f2, err := os.Open(rec.StoragePath)
		if err == nil {
			if info, perr := parser.ExtractSystemInfo(f2); perr == nil {
				_ = s.store.SaveSystemInfo(rec.ID, info)
				log.Printf("parse %s: system info extracted (%d fields)", rec.ID, len(info))
			} else {
				log.Printf("parse %s: system info: %v", rec.ID, perr)
			}
			f2.Close()
		}
	}

	// pass 3: counter time series from dp-monitor / mp-monitor logs.
	// The application ID -> name map is resolved first so the per-app
	// counters can be named rather than numbered.
	var samples parser.Series
	appNames := map[int]string{}
	if status == "parsed" && firewall {
		if fa, err := os.Open(rec.StoragePath); err == nil {
			if got, aerr := parser.ExtractAppIDs(fa); aerr == nil && len(got) > 0 {
				appNames = got
				log.Printf("parse %s: %d application IDs mapped from the content DB", rec.ID, len(got))
			} else if len(got) == 0 {
				log.Printf("parse %s: no content DB in archive; applications will show as app-<id>", rec.ID)
			}
			fa.Close()
		}
		f3, err := os.Open(rec.StoragePath)
		if err == nil {
			if got, cerr := parser.CollectAllCounters(f3, appNames); cerr == nil && len(got) > 0 {
				samples = got
				_ = s.store.SaveCounters(rec.ID, got)
				log.Printf("parse %s: collected %d counter samples", rec.ID, len(got))
			} else if cerr != nil {
				log.Printf("parse %s: counters: %v", rec.ID, cerr)
			}
			f3.Close()
		}
	}

	// pass 4: PAN-OS running config (best-effort — powers the Config tab)
	if status == "parsed" && firewall {
		f4, err := os.Open(rec.StoragePath)
		if err == nil {
			if doc, cerr := parser.ExtractConfig(f4); cerr == nil {
				_ = s.store.SaveConfig(rec.ID, doc)
				log.Printf("parse %s: config from %s (%d bytes, panorama=%v, %d candidates)",
					rec.ID, doc.Path, doc.Size, doc.PanoramaManaged, len(doc.Candidates))
			} else {
				log.Printf("parse %s: config: %v", rec.ID, cerr)
			}
			f4.Close()
		}
	}

	// pass 4b: file-scoped signatures — named log files scanned for known
	// fault patterns. This runs for every archive, not just firewall ones:
	// each signature names the files it reads, so the PAN-OS entries are inert
	// on a GlobalProtect collection and the agent entries are inert on a
	// tech-support file. One catalogue, separated by path.
	if status == "parsed" {
		if f6, ferr := os.Open(rec.StoragePath); ferr == nil {
			if sig, serr := parser.ScanLogSignatures(f6); serr == nil {
				_ = s.store.SaveLogSignatures(rec.ID, sig)
			} else {
				log.Printf("parse %s: log signatures: %v", rec.ID, serr)
			}
			f6.Close()
		}
	}

	// pass 5: anomalies — recurring system-log events plus counter threshold
	// breaches and trends, merged into one list (best-effort). Both sources
	// are PAN-OS-specific; the GP agent's own anomaly rules come separately.
	if status == "parsed" && firewall {
		var groups []parser.AnomalyGroup
		f5, err := os.Open(rec.StoragePath)
		if err == nil {
			if logGroups, aerr := parser.ExtractAnomalies(f5); aerr == nil {
				groups = append(groups, logGroups...)
			} else {
				log.Printf("parse %s: log anomalies: %v", rec.ID, aerr)
			}
			f5.Close()
		}
		fromCounters := parser.CounterAnomalies(samples)
		groups = append(groups, fromCounters...)
		groups = parser.SortAnomalies(groups)
		if len(groups) > 0 {
			_ = s.store.SaveAnomalies(rec.ID, groups)
		} else {
			// still store the empty result so the tab reports "none found"
			// rather than a 404
			_ = s.store.SaveAnomalies(rec.ID, []parser.AnomalyGroup{})
		}
		log.Printf("parse %s: %d anomaly groups (%d from counters)", rec.ID, len(groups), len(fromCounters))
	}

	// pass 6: OOM detection + memory-leak attribution (best-effort — powers
	// the Graphs > Memory / OOM tab). Needs the counters from pass 3 and the
	// archive index from pass 1, so it runs last.
	if status == "parsed" && firewall {
		f6, err := os.Open(rec.StoragePath)
		if err == nil {
			oom, oerr := parser.FindOOMEvents(f6)
			f6.Close()
			if oerr != nil {
				log.Printf("parse %s: oom scan: %v", rec.ID, oerr)
			}
			idx, _ := s.store.ArchiveIndex(rec.ID)
			rep := store.MemoryReport{
				MP:     parser.AnalyzeMemory(samples, oom, "mp"),
				DP:     parser.AnalyzeMemory(samples, oom, "dp"),
				Config: parser.ConfigSizeRisk(idx, samples, "mp"),
			}
			_ = s.store.SaveMemory(rec.ID, rep)
			log.Printf("parse %s: memory analysis (%d OOM events, %d mp suspects)",
				rec.ID, len(oom), len(rep.MP.Suspects))
		}
	}

	// pass 7: CLI dump extras — application statistics and licences
	if status == "parsed" && firewall {
		// Prefer the dataplane's own per-app accounting (panio_infreq, which
		// is a time series) over the one-off CLI snapshot; fall back to the
		// snapshot when the block is absent.
		if st := parser.AppStatsFromSeries(samples, "dp"); st != nil {
			st.Source = "panio_infreq"
			st.NamesResolved = len(appNames) > 0
			_ = s.store.SaveAppStats(rec.ID, st)
			log.Printf("parse %s: app stats from panio_infreq (%d applications)", rec.ID, len(st.Rows))
		} else if f7, err := os.Open(rec.StoragePath); err == nil {
			if st, aerr := parser.ExtractAppStats(f7); aerr == nil {
				st.Source = "show running application statistics"
				st.NamesResolved = true
				_ = s.store.SaveAppStats(rec.ID, st)
				log.Printf("parse %s: app stats from the CLI dump (%d applications)", rec.ID, len(st.Rows))
			} else {
				log.Printf("parse %s: app stats: %v", rec.ID, aerr)
			}
			f7.Close()
		}
		if f8, err := os.Open(rec.StoragePath); err == nil {
			if lics, lerr := parser.ExtractLicenses(f8); lerr == nil {
				_ = s.store.SaveLicenses(rec.ID, lics)
				log.Printf("parse %s: %d licences", rec.ID, len(lics))
			} else {
				log.Printf("parse %s: licences: %v", rec.ID, lerr)
			}
			f8.Close()
		}
	}

	if errMsg != "" {
		log.Printf("parse %s FAILED: %s", rec.ID, errMsg)
	}
	_ = s.store.SetStatus(rec.ID, status, errMsg)
	s.saveMeta(rec.ID)
	return status
}

func (s *Server) handleArchive(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	entries, err := s.store.ArchiveIndex(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "no archive index for this file")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "entries": entries})
}

// parseTimeParam accepts RFC3339 and the HTML datetime-local formats.
func parseTimeParam(v string) (time.Time, bool) {
	if v == "" {
		return time.Time{}, true
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func (s *Server) handleContent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.store.Get(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "file not found")
		return
	}
	path := r.URL.Query().Get("path")
	if path == "" {
		httpError(w, http.StatusBadRequest, "missing ?path= parameter")
		return
	}
	from, okF := parseTimeParam(r.URL.Query().Get("from"))
	to, okT := parseTimeParam(r.URL.Query().Get("to"))
	if !okF || !okT {
		httpError(w, http.StatusBadRequest, "bad from/to timestamp (use YYYY-MM-DDTHH:MM)")
		return
	}

	src, err := os.Open(rec.StoragePath)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "could not open stored archive")
		return
	}
	defer src.Close()

	entry, err := parser.EntryReader(src, path)
	if errors.Is(err, parser.ErrEntryNotFound) {
		httpError(w, http.StatusNotFound, "no such file in archive: "+path)
		return
	}
	if err != nil {
		httpError(w, http.StatusInternalServerError, "could not read archive")
		return
	}

	// structured mode: timestamp + label + message JSON entries, paged so
	// huge logs don't produce huge responses
	if r.URL.Query().Get("format") == "structured" {
		const pageLimit = 50000
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		// ?line= or ?at= asks for the page holding that file line, or the
		// entry nearest that time. Only the server can answer: the client sees
		// one page, and pages count entries, which drift from file lines.
		target := parser.LogTarget{}
		target.Line, _ = strconv.Atoi(r.URL.Query().Get("line"))
		at, okAt := parseTimeParam(r.URL.Query().Get("at"))
		if !okAt {
			httpError(w, http.StatusBadRequest, "bad ?at= timestamp (use YYYY-MM-DDTHH:MM:SS)")
			return
		}
		target.At = at
		entries, st, found := parser.StructureLogPageAt(entry, from, to, offset, pageLimit, target)
		// The file-wide figures travel with the page so an empty result can
		// explain itself: a filter that excludes everything and a file whose
		// timestamps were never parsed look identical without them.
		writeJSON(w, http.StatusOK, map[string]any{
			"entries": entries, "total": st.Total, "offset": found.Offset, "limit": pageLimit,
			"file_total": st.FileTotal, "timestamped": st.Timestamped,
			"first": st.First, "last": st.Last, "structured": st.Structured,
			"target_line": found.Line, "target_ts": found.Ts,
		})
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if from.IsZero() && to.IsZero() {
		_, _ = io.Copy(w, entry)
		return
	}
	// ?numbered=1 prefixes each line with its number in the file and a tab:
	// once lines have been filtered out, position no longer says where one is
	filter := parser.FilterLines
	if r.URL.Query().Get("numbered") == "1" {
		filter = parser.FilterLinesNumbered
	}
	if err := filter(entry, w, from, to); err != nil {
		log.Printf("filter %s %s: %v", id, path, err)
	}
}

func (s *Server) handleCounters(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	metas, err := s.store.CounterNames(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "no counters for this file")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "counters": metas})
}

func (s *Server) handleCounterData(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	names := strings.Split(r.URL.Query().Get("names"), "|")
	clean := names[:0]
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			clean = append(clean, n)
		}
	}
	if len(clean) == 0 {
		httpError(w, http.StatusBadRequest, "missing ?names= parameter (| separated)")
		return
	}
	// generous: the UI no longer caps how many counters may be plotted, and
	// batches its requests, so this only guards against absurd URLs
	if len(clean) > 200 {
		httpError(w, http.StatusBadRequest, "at most 200 counters per request")
		return
	}
	from, okF := parseTimeParam(r.URL.Query().Get("from"))
	to, okT := parseTimeParam(r.URL.Query().Get("to"))
	if !okF || !okT {
		httpError(w, http.StatusBadRequest, "bad from/to timestamp (use YYYY-MM-DDTHH:MM)")
		return
	}
	series, err := s.store.CounterSeries(id, clean, from, to)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "no counters for this file")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "series": series})
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.store.Get(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "file not found")
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 {
		httpError(w, http.StatusBadRequest, "query must be at least 2 characters")
		return
	}
	// optional: restrict to specific archive paths, and grep-style context
	// (which may also be given inline in the query as -A/-B/-C)
	var paths []string
	if pv := r.URL.Query().Get("paths"); strings.TrimSpace(pv) != "" {
		paths = strings.Split(pv, "|")
	}
	before, _ := strconv.Atoi(r.URL.Query().Get("before"))
	after, _ := strconv.Atoi(r.URL.Query().Get("after"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))

	src, err := os.Open(rec.StoragePath)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "could not open stored archive")
		return
	}
	defer src.Close()

	// A deadline, not a hang: a query broad enough to outrun it comes back
	// with partial results flagged as such, which is far more useful than the
	// proxy killing the request and the UI showing nothing.
	ctx, cancel := context.WithTimeout(r.Context(), searchDeadline)
	defer cancel()

	opts := parser.SearchOptions{
		Query: q, Paths: paths, Before: before, After: after, MaxResults: limit,
	}
	var outcome *parser.SearchOutcome
	if sidx, ierr := s.store.SearchIndexFor(id); ierr == nil {
		outcome, err = parser.SearchIndexed(ctx, sidx, src, opts)
	} else {
		// still parsing, or the index could not be built
		outcome, err = parser.SearchArchive(src, opts)
	}
	if err != nil {
		httpError(w, http.StatusInternalServerError, "search failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"query": q, "paths": paths,
		"results":      outcome.Results,
		"truncated":    outcome.Truncated,
		"capped_files": outcome.CappedFiles,
		"limit":        outcome.Limit,
		"indexed":      outcome.Indexed,
		"candidates":   outcome.Candidates,
		"scanned":      outcome.Scanned,
		"timed_out":    outcome.TimedOut,
		"filter":       outcome.Filter,
		"filter_error": outcome.FilterError,
	})
}

// handleMatches gives the line numbers where a query matches in one file,
// within the same from/to range the content endpoint takes. As there,
// ?format=structured means the table's rows rather than the raw lines.
func (s *Server) handleMatches(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.store.Get(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "file not found")
		return
	}
	path := r.URL.Query().Get("path")
	if path == "" {
		httpError(w, http.StatusBadRequest, "missing ?path= parameter")
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 {
		httpError(w, http.StatusBadRequest, "query must be at least 2 characters")
		return
	}
	from, okF := parseTimeParam(r.URL.Query().Get("from"))
	to, okT := parseTimeParam(r.URL.Query().Get("to"))
	if !okF || !okT {
		httpError(w, http.StatusBadRequest, "bad from/to timestamp (use YYYY-MM-DDTHH:MM)")
		return
	}

	src, err := os.Open(rec.StoragePath)
	if err != nil {
		httpError(w, http.StatusInternalServerError, "could not open stored archive")
		return
	}
	defer src.Close()
	sidx, err := s.store.SearchIndexFor(id)
	if err != nil {
		sidx = nil // still parsing, or the index could not be built
	}
	entry, done, err := parser.OpenEntry(sidx, src, path)
	if errors.Is(err, parser.ErrEntryNotFound) {
		httpError(w, http.StatusNotFound, "no such file in archive: "+path)
		return
	}
	if err != nil {
		httpError(w, http.StatusInternalServerError, "could not read archive")
		return
	}
	defer done()

	ctx, cancel := context.WithTimeout(r.Context(), searchDeadline)
	defer cancel()
	var res *parser.LineMatches
	if r.URL.Query().Get("format") == "structured" {
		res, err = parser.MatchRows(ctx, entry, q, r.URL.Query().Get("regex") == "1", from, to)
	} else {
		res, err = parser.MatchLines(ctx, entry, q, from, to)
	}
	if err != nil {
		httpError(w, http.StatusInternalServerError, "search failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rep, err := s.store.GPFor(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "this file is not a GlobalProtect agent collection")
		return
	}
	// nil slices marshal as null, which the UI would have to special-case
	if rep.Timeline == nil {
		rep.Timeline = []parser.GPEvent{}
	}
	if rep.Attempts == nil {
		rep.Attempts = []parser.GPAttempt{}
	}
	if rep.Portals == nil {
		rep.Portals = []parser.GPPortal{}
	}
	if rep.Auth == nil {
		rep.Auth = []parser.GPAuthEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"file_id":  id,
		"overview": rep.Overview,
		"timeline": rep.Timeline,
		"attempts": rep.Attempts,
		"gateways": rep.Gateways,
		"facts":    rep.Facts,
		"portals":  rep.Portals,
		"hip":      rep.HIP,
		"auth":     rep.Auth,
		"stages":   parser.GPStateOrder,
	})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	doc, err := s.store.Config(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "no config extracted for this file")
		return
	}
	rec, rerr := s.store.Get(id)
	if rerr != nil {
		httpError(w, http.StatusNotFound, "file not found")
		return
	}

	tree, terr := s.configTree(id, rec.StoragePath, doc.Path)
	if terr != nil {
		log.Printf("config %s: parse %s: %v", id, doc.Path, terr)
		httpError(w, http.StatusInternalServerError, "could not parse "+doc.Path)
		return
	}

	// copy the metadata and attach the freshly parsed tree for this response
	out := *doc
	out.Root = tree
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "config": out})
}

// configTree parses the config for a file, caching the most recent one. The
// tree is not kept in the store: one Panorama merged config per uploaded file
// was enough to exhaust the container.
func (s *Server) configTree(id, storagePath, cfgPath string) (*parser.ConfigNode, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if s.cfgID == id && s.cfgTree != nil {
		return s.cfgTree, nil
	}
	f, err := os.Open(storagePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tree, err := parser.ParseConfigTree(f, cfgPath)
	if err != nil {
		return nil, err
	}
	// hold only one at a time
	s.cfgID, s.cfgTree = id, tree
	return tree, nil
}

func (s *Server) handleAnomalies(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	groups, err := s.store.Anomalies(id)
	sig, sigErr := s.store.LogSignatures(id)
	// Anomaly groups are a PAN-OS notion, so a GlobalProtect collection has
	// none — but it can still have signature findings. 404 only when there is
	// genuinely nothing, or the agent's findings would be unreachable.
	if errors.Is(err, store.ErrNotFound) && sigErr != nil {
		httpError(w, http.StatusNotFound, "no anomalies extracted for this file")
		return
	}
	if sigErr != nil {
		sig = nil
	}
	if groups == nil {
		groups = []parser.AnomalyGroup{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"file_id": id, "anomalies": groups, "signatures": sig,
	})
}

func (s *Server) handleMemory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rep, err := s.store.MemoryFor(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "no memory analysis for this file")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "memory": rep})
}

func (s *Server) handleAppStats(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := s.store.AppStats(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "no application statistics for this file")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "app_stats": st})
}

func (s *Server) handleLicenses(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	lics, err := s.store.Licenses(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "no licence information for this file")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "licenses": lics})
}

func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	info, err := s.store.SystemInfo(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "no system info for this file")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "info": info})
}

func (s *Server) handleList(w http.ResponseWriter, _ *http.Request) {
	files, err := s.store.List()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "could not list files")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files})
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	f, err := s.store.Get(r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "file not found")
		return
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.diskMu.Lock()
	defer s.diskMu.Unlock()
	f, err := s.store.Get(id)
	if errors.Is(err, store.ErrNotFound) {
		httpError(w, http.StatusNotFound, "file not found")
		return
	}
	// Delete the stored files first, then the registry entry (phase 2: also
	// cascade-delete parsed data). The search blob is several times the size
	// of the archive, so leaving it behind would quietly fill the disk.
	if f.StoragePath != "" {
		os.Remove(f.StoragePath)
		os.Remove(searchBlobPath(f.StoragePath))
		os.Remove(metaPath(f.StoragePath))
		os.Remove(bookmarksPath(f.StoragePath))
	}
	if err := s.store.Delete(id); err != nil {
		httpError(w, http.StatusInternalServerError, "could not delete file")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
