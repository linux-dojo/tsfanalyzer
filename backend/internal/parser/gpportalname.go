// Package parser: gpportalname.go is the one place that decides which portal a
// PanGPS line names, and makes every per-portal view agree on the spelling.
//
// The portal selector filters attempts, authentications and gateways by exact
// portal address. Those records and the selector's own list are built by
// different scans, so an address one of them misses is a row that shows under
// "All portals" and under no portal at all.
package parser

import (
	"regexp"
	"strings"
)

var (
	// "Portal gp.example.com, user EXAMPLE\alice, logonDomain , saved user …"
	// is written while a cycle is being set up, just before its state change,
	// and is there even when the cycle never gets as far as a cookie.
	gpCyclePortalRe = regexp.MustCompile(`(?:^|\s)Portal (\S+), user ([^,]*), logonDomain`)

	gpPreloginGatewayRe = regexp.MustCompile(
		`(?i)Prelogin to gateway .*?([a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+)(?:[\s(,]|$)`)
	gpTunnelGatewayRe = regexp.MustCompile(`(?i)Try to create tunnel with gateway ([^\s,(]+)`)
	gpAuthMethodRe    = regexp.MustCompile(`(?i)(portal|gateway) auth method: (\w+)`)
)

// gpPortalMention is what a line says about the portal in use.
type gpPortalMention struct {
	Portal string
	User   string // empty for the machine's own pre-logon identity
	// Upcoming marks the set-up line, which describes the cycle about to start
	// rather than the one still open when it is written.
	Upcoming bool
}

// gpNamedPortal reads the portal address out of a PanGPS line. Only wordings
// that name a portal unambiguously are accepted: a loose "portal <host>" match
// also picks up identity providers.
func gpNamedPortal(msg string) (gpPortalMention, bool) {
	var m gpPortalMention
	if x := gpCyclePortalRe.FindStringSubmatch(msg); x != nil {
		m = gpPortalMention{Portal: x[1], User: x[2], Upcoming: true}
		if i := strings.LastIndex(m.User, `\`); i >= 0 {
			m.User = m.User[i+1:]
		}
	} else if x := gpReqPortalRe.FindStringSubmatch(msg); x != nil && gpPreloginSentRe.MatchString(msg) {
		m.Portal = x[1]
	} else if x := pCookieAnyRe.FindStringSubmatch(msg); x != nil {
		m.Portal = x[1]
		if u := pCookiePortalRe.FindStringSubmatch(msg); u != nil {
			m.User = u[2]
		}
	} else if x := pPortalDoneRe.FindStringSubmatch(msg); x != nil {
		m.Portal = x[1]
	} else {
		return m, false
	}
	m.Portal = strings.TrimSuffix(m.Portal, ".")
	m.User = strings.TrimSuffix(strings.TrimSpace(m.User), ".")
	if strings.EqualFold(m.User, "pre-logon") {
		m.User = ""
	}
	return m, m.Portal != ""
}

// ReconcileGPPortals makes the selector's portal list and the records it
// filters use the same addresses, and returns the completed list.
//
//   - Addresses that differ only in case take the list's spelling.
//   - A portal that was tried but never got far enough to be listed is added,
//     so its failed attempts can be selected.
//   - Records that name no portal are given the portal when there is only one.
//     With several they stay blank, since picking one would be a guess.
//
// Call it before GPAuthEvents, which copies the portal from the attempts.
func ReconcileGPPortals(portals []GPPortal, attempts []GPAttempt, gws *GPGatewaySelection) []GPPortal {
	known := map[string]int{}
	for i, p := range portals {
		known[strings.ToLower(p.Address)] = i
	}
	for i := range attempts {
		a := &attempts[i]
		if a.Portal == "" {
			continue
		}
		key := strings.ToLower(a.Portal)
		j, ok := known[key]
		if !ok {
			j = len(portals)
			known[key] = j
			portals = append(portals, GPPortal{
				Address: a.Portal, User: a.User, Gateways: []GPPortalGateway{},
				FirstSeen: a.Start, LastSeen: a.End,
			})
		}
		a.Portal = portals[j].Address
	}
	only := ""
	if len(portals) == 1 {
		only = portals[0].Address
	}
	for i := range attempts {
		if attempts[i].Portal == "" {
			attempts[i].Portal = only
		}
	}
	if gws != nil {
		for i := range gws.Gateways {
			g := &gws.Gateways[i]
			if g.Portal == "" {
				g.Portal = only
			} else if j, ok := known[strings.ToLower(g.Portal)]; ok {
				g.Portal = portals[j].Address
			}
		}
	}
	return portals
}
