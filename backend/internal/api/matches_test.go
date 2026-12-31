package api

import (
	"strings"
	"testing"
)

func TestMatchesEndpoint(t *testing.T) {
	srv := newTestServer(t)
	base := "/api/v1/files/" + uploadAndParse(t, srv) + "/matches"
	const path = "?path=tmp/cli/techsupport.txt"
	for _, c := range []struct {
		url  string
		code int
		body string
	}{
		{base + path + "&q=serial", 200, `"lines":[4],"total":1`},
		{base + path + "&q=serial&format=structured", 200, `"total":1`},
		{base + path + "&q=/^serial/&format=structured&regex=1", 200, `"total":1`},
		{base + path + "&q=absent", 200, `"lines":[],"total":0`},
		// none of these lines carry a time, so a lower bound excludes them
		{base + path + "&q=serial&from=2026-01-01T00:00", 200, `"total":0`},
		{base + path + "&q=serial&from=noon", 400, "bad from/to"},
		{base + path + "&q=s", 400, "at least 2"},
		{base + "?q=serial", 400, "missing ?path="},
		{base + "?q=serial&path=nope", 404, "no such file"},
		{"/api/v1/files/nope/matches" + path + "&q=serial", 404, "file not found"},
	} {
		if rec := do(srv, "GET", c.url, ""); rec.Code != c.code || !strings.Contains(rec.Body.String(), c.body) {
			t.Errorf("%s: %d %s", c.url, rec.Code, rec.Body)
		}
	}
}
