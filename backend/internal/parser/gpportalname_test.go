package parser

import (
	"bytes"
	"testing"
)

// Two portals tried in turn on one endpoint, as a macOS trace writes it. The
// first attempt at each stops before any cookie line, so the set-up line is the
// only thing naming its portal, and the set-up line for the lab portal is
// written while the corporate attempt is still open.
const gpsTwoPortalCycles = `P 100-T1   08/24/2026 11:47:15:366 Debug(4226): Portal corp.example.com, user EXAMPLE\alice, logonDomain , saved user EXAMPLE\alice, path /Users/alice/
P 100-T1   08/24/2026 11:47:15:368 Debug(8846): --Set state to Retrieving configuration...
P 100-T1   08/24/2026 11:47:18:795 Debug(8908): ----Portal Pre-login starts----
P 100-T1   08/24/2026 11:47:20:082 Debug(11370): ----Portal Login starts----
P 100-T1   08/24/2026 11:51:35:410 Debug(4226): Portal corp.example.com, user EXAMPLE\alice, logonDomain , saved user EXAMPLE\alice, path /Users/alice/
P 100-T1   08/24/2026 11:51:35:419 Debug(8846): --Set state to Retrieving configuration...
P 100-T1   08/24/2026 11:51:37:352 Debug(8908): ----Portal Pre-login starts----
P 100-T1   08/24/2026 11:51:37:353 Debug(11370): ----Portal Login starts----
P 100-T1   08/24/2026 11:51:37:410 Debug(17525): Portal auth method: saml, auth src: IDP
P 100-T1   08/24/2026 11:51:42:925 Debug( 346): Parse gateway list for user EXAMPLE\alice
P 100-T1   08/24/2026 11:51:42:926 Debug(6587): Gateway gw1.example.com(Gateway One): ipv4 192.0.2.10, ipv6 , FQDN yes
P 100-T1   08/24/2026 11:52:05:131 Debug(3866): ----Gateway Pre-login starts----
P 100-T1   08/24/2026 11:52:05:409 Debug(4040): Prelogin to gateway (null) gw1.example.com without ipv6
P 100-T1   08/24/2026 11:52:05:411 Debug(4378): ----Gateway Login starts----
P 100-T1   08/24/2026 11:52:05:412 Debug(3293): Unserialized non-empty cookie for portal corp.example.com and user alice
P 100-T1   08/24/2026 11:52:27:601 Debug(2791): ----Tunnel Creation starts----
P 100-T1   08/24/2026 11:52:30:605 Debug(8846): --Set state to Connected
P 100-T1   08/24/2026 11:58:29:715 Debug(8846): --Set state to Disconnected
P 100-T1   08/24/2026 11:58:29:763 Debug(4226): Portal lab.example.net, user EXAMPLE\bob, logonDomain , saved user EXAMPLE\bob, path /Users/alice/
P 100-T1   08/24/2026 11:58:29:767 Debug(8846): --Set state to Retrieving configuration...
P 100-T1   08/24/2026 11:58:30:558 Debug(8908): ----Portal Pre-login starts----
P 100-T1   08/24/2026 11:58:32:221 Debug(11370): ----Portal Login starts----
P 100-T1   08/24/2026 12:09:09:345 Debug( 346): Parse gateway list for user EXAMPLE\bob
P 100-T1   08/24/2026 12:09:09:346 Debug(6587): Gateway gw2.example.net(Gateway Two): ipv4 192.0.2.20, ipv6 , FQDN yes`

// The event log spans the whole period, so its score for the corporate round
// must not be applied to the lab round that came later.
const gpEventTwoPortalScores = `08/24/2026 11:52:31:000 [Info ]: Gateway selection(Priority-TCP-SSL-Weight): Gateway One(1-10-20-30)
08/24/2026 12:09:10:000 [Info ]: Gateway selection(Priority-TCP-SSL-Weight): Gateway Two(2-11-21-31)`

func TestEveryAttemptAndSignInBelongsToItsPortal(t *testing.T) {
	tgz := buildMultiTgz(t, map[string]string{
		"PanGPS.log": gpsTwoPortalCycles, "pan_gp_event.log": gpEventTwoPortalScores,
	})
	attempts, err := ExtractGPStateAttempts(bytes.NewReader(tgz))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"corp.example.com", "corp.example.com", "lab.example.net"}
	if len(attempts) != len(want) {
		t.Fatalf("got %d attempts, want %d", len(attempts), len(want))
	}
	for i, a := range attempts {
		if a.Portal != want[i] {
			t.Errorf("attempt %d portal = %q, want %q", i, a.Portal, want[i])
		}
	}
	if a := attempts[1]; a.User != "alice" || a.Gateway != "gw1.example.com" || a.PortalAuth != "saml" {
		t.Errorf("user, gateway, method = %q, %q, %q", a.User, a.Gateway, a.PortalAuth)
	}
	if attempts[2].User != "bob" {
		t.Errorf("lab user = %q, want bob", attempts[2].User)
	}

	// The selector's own list, then the filter the page applies: the portals
	// must add up to everything shown under "All portals".
	portals, err := ExtractGPPortals(bytes.NewReader(tgz))
	if err != nil {
		t.Fatal(err)
	}
	gws, err := ExtractGPGateways(bytes.NewReader(tgz))
	if err != nil {
		t.Fatal(err)
	}
	portals = ReconcileGPPortals(portals, attempts, gws)
	auth := GPAuthEvents(attempts)
	total := 0
	for _, p := range portals {
		n := 0
		for _, e := range auth {
			if e.Portal == p.Address {
				n++
			}
		}
		if n == 0 {
			t.Errorf("selecting %s shows no authentications", p.Address)
		}
		total += n
	}
	if len(portals) != 2 || total != len(auth) {
		t.Errorf("%d portals cover %d of %d authentications", len(portals), total, len(auth))
	}

	if len(gws.Gateways) != 2 {
		t.Fatalf("got %d gateways, want 2: %+v", len(gws.Gateways), gws.Gateways)
	}
	for _, g := range gws.Gateways {
		wantPortal, wantWeight := "corp.example.com", 30
		if g.FQDN == "gw2.example.net" {
			wantPortal, wantWeight = "lab.example.net", 31
		}
		if g.Portal != wantPortal || g.Weight == nil || *g.Weight != wantWeight {
			t.Errorf("%s: portal %q weight %v, want %q %d", g.FQDN, g.Portal, g.Weight, wantPortal, wantWeight)
		}
	}
}

// Windows names the portal in the pre-login request instead.
func TestPortalFromPreloginRequest(t *testing.T) {
	at := attemptsFromState([]stateLine{
		sl("08:00:00", "----Portal Pre-login starts----"),
		sl("08:00:01", "REQID=1,IPADDR=corp.example.com,PORT=443,URL=/global-protect/prelogin.esp,POST=1"),
		sl("08:00:05", "--Set state to Disconnected"),
		sl("09:00:00", "----Portal Pre-login starts----"),
		sl("09:00:01", "REQID=2,IPADDR=lab.example.net,PORT=443,URL=/global-protect/prelogin.esp,POST=1"),
		sl("09:00:02", "REQID=3,IPADDR=gw9.example.net,PORT=443,URL=/ssl-vpn/prelogin.esp,POST=1"),
	})
	if len(at) != 2 || at[0].Portal != "corp.example.com" || at[1].Portal != "lab.example.net" {
		t.Fatalf("attempts = %+v", at)
	}
}

func TestReconcileGPPortals(t *testing.T) {
	// a portal that was tried but never listed becomes selectable, spelling
	// follows the list, and an unnamed attempt is not guessed at
	at := []GPAttempt{{Portal: "CORP.example.com"}, {Portal: "down.example.org"}, {}}
	ps := ReconcileGPPortals([]GPPortal{{Address: "corp.example.com"}}, at, nil)
	if len(ps) != 2 || ps[1].Address != "down.example.org" || ps[1].Gateways == nil {
		t.Errorf("portals = %+v", ps)
	}
	if at[0].Portal != "corp.example.com" || at[2].Portal != "" {
		t.Errorf("attempt portals = %q, %q", at[0].Portal, at[2].Portal)
	}

	// with one portal there is nothing to guess
	at = []GPAttempt{{}}
	gw := &GPGatewaySelection{Gateways: []GPGateway{{FQDN: "gw"}}}
	ReconcileGPPortals([]GPPortal{{Address: "corp.example.com"}}, at, gw)
	if at[0].Portal != "corp.example.com" || gw.Gateways[0].Portal != "corp.example.com" {
		t.Errorf("single portal not applied: %q, %q", at[0].Portal, gw.Gateways[0].Portal)
	}
}

// Portal Processing opens the cycle, so it must not make a rejected sign-in
// look as though it had been passed on the way to a later stage.
func TestRejectedPortalSignInIsNotASuccess(t *testing.T) {
	at := attemptsFromState([]stateLine{
		sl("11:47:13", "----Portal Processing starts----"),
		sl("11:47:15", "Portal corp.example.com, user pre-logon, logonDomain , saved user , path /Library/"),
		sl("11:47:15", "--Set state to Retrieving configuration..."),
		sl("11:47:18", "----Portal Pre-login starts----"),
		sl("11:47:20", "----Portal Login starts----"),
		sl("11:47:20", "portal status is User authentication failed."),
		sl("11:47:20", "--Set state to Disconnected"),
	})
	auth := GPAuthEvents(at)
	if len(auth) != 1 || auth[0].Outcome != "failed" || auth[0].Portal != "corp.example.com" {
		t.Errorf("auth = %+v, want one failed sign-in at corp.example.com", auth)
	}
}
