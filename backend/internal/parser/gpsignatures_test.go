package parser

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"
)

const (
	macPfx = "P3094-T41335 08/24/2026 15:10:23:610 Debug( 416): "
	winPfx = "(P11496-T6520)Info (11298): 08/24/26 15:10:23:610 "
	evtPfx = "08/24/2026 15:10:23:610 [Info ]: "
)

// One line per signature, in the wording the agent uses.
var gpFaultLines = []struct{ id, path, line string }{
	{"gp_crash", "PanGPS-2026-08-18-195738.ips", `  "termination" : {"flags":0,"code":11,"indicator":"Segmentation fault: 11"},`},
	{"gp_components", "PanGPS.log", winPfx + "load resurce dll failed!"},
	{"gp_components", "PanGPS.log", winPfx + "Failed to get active PanGPA or explorer pid"},
	{"gp_drbg", "PanGPS.1.log", macPfx + "DRBG selftest: FAILED, error: error:2D08D065:FIPS routines"},
	{"gp_install", "PanGPS.log", winPfx + "MSI installer execution failed"},
	{"gp_install", "PanGPInstall.log", "error 3 while copying C:\\Program Files\\PANGPA.EXE"},
	{"gp_msi_abort", "PanGPMsi.log", "Action ended 10:00:00: InstallFinalize. Return value 3."},
	{"gp_driver_install", "setupapi.dev.log", "!!!  sto: Failed to copy gpfltdrv.sys"},
	{"gp_wmi", "PanGPS.log", winPfx + "ConnectServer failed with error code 80010114"},
	{"gp_wmi", "ProcessInfo.txt", "ERROR: Description = Invalid class"},
	{"gp_cbl", "PanPlapProvider.log", winPfx + "socket connect failed"},
	{"gp_adem", "palo_alto_networks_dem_agent.log", "2026-08-24 ERROR cannot reach service"},
	{"gp_diag", "pan_gp_trb.log", "gateway test: failed"},
	{"gp_unreachable", "pan_gp_event.log", evtPfx + "Gateway X: The network connection is unreachable or the gateway is unresponsive."},
	{"gp_tcp_connect", "PanGPS.log", macPfx + "Failed to connect to 192.0.2.1 on 443 with return value -1 and socket error 51(Network is unreachable)"},
	{"gp_tcp_connect", "PanGPS.log", winPfx + "connect failed with 5 seconds timeout"},
	{"gp_dns", "PanGPS.log", winPfx + "DnsQuery returns 1460"},
	{"gp_dns", "PanGPS.log", winPfx + "getaddrinfo failed with error 11001"},
	{"gp_ihd", "PanGPS.log", winPfx + "DnsQuery returns 9003"},
	{"gp_ihd", "PanGPS.log", macPfx + "Received DNS reverse lookup response error -65554"},
	{"gp_captive", "PanGPS.log", winPfx + "CaptivePortalDetectionThread: captive portal is detected"},
	{"gp_503", "PanGPS.log", "HTTP/1.1 503 Service Unavailable"},
	{"gp_dpapi", "PanGPS.log", winPfx + "encrypt memory failed with error -2146892987"},
	{"gp_portal_config", "PanGPS.log", winPfx + "pre-login error message: GlobalProtect portal does not exist"},
	{"gp_portal_config", "PanGPS.log", winPfx + "Matching client config not found"},
	{"gp_invalid_portal", "PanGPA.log", "\t<portal-status>Invalid portal</portal-status>"},
	{"gp_region", "PanGPS.log", winPfx + "One external gateway and it's priority is -2, region does not match"},
	{"gp_manual_gw", "PanGPS.log", winPfx + "Cannot retrieve gateway ip while processing manual set gateway"},
	{"gp_license", "PanGPS.log", "<license>no</license>"},
	{"gp_http413", "PanGPS.log", winPfx + "http request status code = 413"},
	{"gp_gw_logout", "PanGPS.log", winPfx + "Received logout command from gateway"},
	{"gp_rediscover", "PanGPS.log", winPfx + "Set network discover event because of invalid gateway auth cookie"},
	{"gp_auth_failed", "PanGPS.log", macPfx + "Auth failed. Private header is auth-failed-invalid-cookie"},
	{"gp_no_cookie", "PanGPS.log", macPfx + "Unserialized empty cookie for portal p and user u"},
	{"gp_saml", "PanGPA.log", winPfx + "saml auth failed, status = -1"},
	{"gp_cas", "PanGPS.log", macPfx + "Return false for saml/cas auth"},
	{"gp_user_changed", "PanGPS.log", winPfx + "Update user name from alice to alice@example.com"},
	{"gp_prelogin", "PanGPS.log", winPfx + "Failed to pre-login to the portal p. Error 12044"},
	{"gp_passcode", "PanGPS.log", winPfx + "CheckPasscode - passcode mismatch"},
	{"gp_server_cert", "pan_gp_event.log", evtPfx + "Gateway X: Could not verify the server certificate of the gateway."},
	{"gp_server_cert", "PanGPS.log", macPfx + "SecTrust error CSSMERR_TP_NOT_TRUSTED"},
	{"gp_private_ca", "PanGPS.log", macPfx + "Unable to verify server cert. Result is self signed certificate in certificate chain"},
	{"gp_ca_file", "PanGPS.log", macPfx + "Failed to X509_LOOKUP_load_file"},
	{"gp_tls", "PanGPS.log", winPfx + "SSL_connect:error in SSLv3/TLS write client hello"},
	{"gp_client_cert", "PanGPS.log", macPfx + "error detail is Client cert usage check failed"},
	{"gp_client_cert_asked", "PanGPA.log", winPfx + "ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED"},
	{"gp_adapter", "PanGPS.log", winPfx + "Failed to find PANGP virtual adapter interface"},
	{"gp_adapter_ip", "PanGPS.log", winPfx + "IpReleaseAddress failed: The RPC server is unavailable"},
	{"gp_tunnel_down", "pan_gp_event.log", evtPfx + "Tunnel is down due to packet sending failure."},
	{"gp_tunnel_down", "pan_gp_event.log", evtPfx + "Tunnel is down due to keep-alive timeout."},
	{"gp_net_change", "pan_gp_event.log", evtPfx + "Tunnel is down due to network change."},
	{"gp_keepalive", "PanGPS.log", winPfx + "Too many outstanding keepalive"},
	{"gp_no_retry", "pan_gp_event.log", evtPfx + "No tunnel retry since it is disabled"},
	{"gp_gw_in_tunnel", "PanGPS.log", macPfx + "Gateway routed through virtual interface utun0-utun0"},
	{"gp_send_failed", "PanGPS.log", macPfx + "send(116) failed: 51(Network is unreachable)"},
	{"gp_send_failed", "PanGPS.log", winPfx + "send failed: 10022"},
	{"gp_oversized", "PanGPS.log", winPfx + "IPSec tunnel receive failed with error 10040"},
	{"gp_replay", "PanGPS.log", macPfx + "IPSec anti-replay statistics: outside window count 0, replay count 7"},
	{"gp_replay", "PanGPS.log", winPfx + "ipsec decap: replay check failed"},
	{"gp_slow_link", "PanGPS.log", winPfx + "send(1400) success with 6 tries"},
	{"gp_route_skip", "PanGPS.log", macPfx + "NetworkConnectionMonitorThread: Detected route change, but skip network discovery."},
	{"gp_drv_send", "debug_drv.log", "08/24/2026 15:14:35.610675[Debug  447]: Send packet callback func fails: -1!"},
	{"gp_split_dns", "PanGPS.log", winPfx + "HandleDnsCallback: failed to parse dns req packet"},
	{"gp_split_reject", "PanGPS.log", winPfx + "ST,READER, return reject DNS now"},
	{"gp_non_tunnel_src", "PanGPS.log", winPfx + "Received an IP packet with a non-tunnel source IP 192.0.2.9, discarded"},
	{"gp_conflict_service", "ProcessInfo.txt", "KillerNetworkService.exe   4312 Services"},
	{"gp_mac_ext", "PanNExt.log", "P 915-T6147  08/24/2026 15:20:35:124 Error( 655): system ext connector connect failed, 61"},
	{"gp_mac_ext_dns", "PanNExt.log", macPfx + "command GPLOCK_CMD_DNS_RESP_PACKET timeout. no resp."},
	{"gp_hip_send", "PanGPS.log", macPfx + "SendHipReportToGateway gw returns FALSE."},
	{"gp_opswat", "PanGpHipMp.log", macPfx + "Opswat Error(-25): COM error"},
	{"gp_proxy", "PanProxyAgent.log", "(P823-T6290)error08/24/26 11:50:22:381 (94): pac file download failed"},
	{"gp_proxy_error", "PanProxyAgent.log", "(P823-T6290)error08/24/26 11:50:22:381 (94): Proxy Agent fail to clean up. Error: 1"},
	{"gp_upload", "PanGPS.log", winPfx + "CdlApi: failed to get cdl server url"},
	{"gp_secret", "PanGPS.log", "<passwd>hunter2</passwd>"},
}

func TestGPSignaturesMatchTheirFaults(t *testing.T) {
	covered := map[string]bool{}
	for _, c := range gpFaultLines {
		covered[c.id] = true
		got := ids(scanLines(c.path, c.line))
		if len(got) != 1 || got[c.id] != 1 {
			t.Errorf("%s %q: got %v, want only %s", c.path, c.line, got, c.id)
		}
	}
	for _, s := range gpSignatures {
		if !covered[s.ID] {
			t.Errorf("%s has no example line", s.ID)
		}
		if s.Area == "" {
			t.Errorf("%s has no area", s.ID)
		}
	}
}

// Lines a healthy agent writes, which look close to a fault.
func TestGPSignaturesIgnoreHealthyLines(t *testing.T) {
	for _, c := range []struct{ path, line string }{
		{"PanGPS.log", macPfx + "Portal config does not exist, try registry/plist"},
		{"PanGPS.log", macPfx + "pan_read_text_from_file(): File does not exist. File: /Library/dalog.dat"},
		{"PanGPS.log", macPfx + "IPSec anti-replay statistics: outside window count 0, replay count 0"},
		{"PanGPS.log", macPfx + "CPD, CaptivePortalDetectionThread: captive portal is not detected for CP server. iStatus = 0"},
		{"PanGPS.log", macPfx + "TriggerCaptivePortalDetection()  return due to captive portal detection is in progress (0)"},
		{"PanGPS.log", macPfx + "Received keep-alive response, latency is 8"},
		{"PanGPS.log", macPfx + "DLSA: rtm with error 3, not local route."},
		{"PanGPS.log", macPfx + "Unserialized non-empty cookie for portal p and user u"},
		{"PanGPS.log", macPfx + "Update user name from alice to alice"},
		{"PanGPS.log", macPfx + "Show Gateway X: Could not verify the server certificate of the gateway."},
		{"PanGPS.log", macPfx + "Client cert error detail is Client cert usage check failed"},
		{"PanGPS.log", macPfx + "<password-label>Password</password-label>"},
		{"PanGPA.log", "<passwd>********</passwd>"},
		{"PanGPA.log", "<passwd></passwd>"},
		{"PanGPA.log", "<passwd-expire-days>30</passwd-expire-days>"},
		{"PanGpHip.log", macPfx + "Opswat Error(-12): An error when a method call was made on a component that does not implement it."},
		{"pan_gp_event.log", evtPfx + "Tunnel is down due to disconnection."},
		{"PanPlapProvider.log", winPfx + "connect returned error 0"},
		// AppleDouble companion of the crash report
		{"._PanGPS-2026-08-18-195738.ips", `"termination" : {"indicator":"x"}`},
	} {
		if got := ids(scanLines(c.path, c.line)); len(got) != 0 {
			t.Errorf("%s %q matched %v", c.path, c.line, got)
		}
	}
}

// The literal pre-check must never reject a line its pattern matches.
func TestLineGateNeverHidesAMatch(t *testing.T) {
	for _, c := range gpFaultLines {
		for _, s := range logSignatures {
			if s.Re.MatchString(c.line) && !newLineGate(s.Re).mayMatch(foldLine(nil, []byte(c.line))) {
				t.Errorf("%s: gate rejected %q", s.ID, c.line)
			}
		}
	}
}

func scanBundle(t *testing.T, files map[string]string) *LogSignatureReport {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	rep, err := ScanLogSignatures(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func onlyGroup(t *testing.T, rep *LogSignatureReport) LogFindingGroup {
	t.Helper()
	if len(rep.Groups) != 1 {
		t.Fatalf("got %d groups, want 1: %+v", len(rep.Groups), rep.Groups)
	}
	return rep.Groups[0]
}

func TestGPFindingsGroupAcrossThreadsAndCarryTimes(t *testing.T) {
	g := onlyGroup(t, scanBundle(t, map[string]string{"PanGPS.log": "" +
		"P3094-T41335 08/24/2026 15:10:23:610 Error( 416): send(116) failed: 51(Network is unreachable)\n" +
		"P  94-T7     08/24/2026 15:14:35:600 Error( 416): send(98) failed: 51(Network is unreachable)\n"}))
	if g.Count != 2 || g.First != "2026-08-24 15:10:23" || g.Last != "2026-08-24 15:14:35" {
		t.Errorf("count %d, %s to %s", g.Count, g.First, g.Last)
	}
	if strings.Contains(g.Pattern, "T<n>") {
		t.Errorf("the prefix is still in the pattern: %q", g.Pattern)
	}
}

// A dump's lines have no time of their own.
func TestGPFindingInDumpTakesTheTimeAbove(t *testing.T) {
	g := onlyGroup(t, scanBundle(t, map[string]string{
		"PanGPA.log": macPfx + "status is\n\t<portal-status>Invalid portal</portal-status>\n"}))
	if g.First != "2026-08-24 15:10:23" || g.Events[0].Line != 2 {
		t.Errorf("at %q, line %d", g.First, g.Events[0].Line)
	}
}

func TestGPCrashReportTime(t *testing.T) {
	g := onlyGroup(t, scanBundle(t, map[string]string{"PanGPS-x.ips": `{"app_name":"PanGPS","timestamp":"2026-08-18 19:57:38.00 +0530"}` +
		"\n" + `"termination" : {"indicator":"Segmentation fault: 11"}` + "\n"}))
	if g.First != "2026-08-18 19:57:38" {
		t.Errorf("time = %q", g.First)
	}
}

func TestGPSecretIsNotRepeated(t *testing.T) {
	rep := scanBundle(t, map[string]string{"PanGPS.log": macPfx + "user=a&passwd=hunter2 x&b=1 <passwd>hunter2 y</passwd>\n"})
	if out := fmt.Sprintf("%+v", rep.Groups); len(rep.Groups) != 1 || strings.Contains(out, "hunter2") {
		t.Errorf("groups: %s", out)
	}
}

// Windows Installer logs are UTF-16.
func TestGPUTF16InstallLog(t *testing.T) {
	var b bytes.Buffer
	b.Write([]byte{0xff, 0xfe})
	binary.Write(&b, binary.LittleEndian, utf16.Encode([]rune("ok\r\nInstallFinalize. Return value 3.\r\n")))
	g := onlyGroup(t, scanBundle(t, map[string]string{"PanGPMsi.log": b.String()}))
	if g.ID != "gp_msi_abort" || g.Events[0].Line != 2 {
		t.Errorf("got %s at line %d", g.ID, g.Events[0].Line)
	}
}

func TestSignatureCountsStayExactAndTitlesNameWhatRan(t *testing.T) {
	rep := scanBundle(t, map[string]string{"pan_gp_event.log": strings.Repeat(evtPfx+"Tunnel is down due to packet sending failure.\n", maxPerSignature+100)})
	g := onlyGroup(t, rep)
	if g.Count != maxPerSignature+100 || len(g.Events) != maxEventsPerGroup || !g.Truncated {
		t.Errorf("count %d, %d events, truncated %v", g.Count, len(g.Events), g.Truncated)
	}
	if rep.Titles["gp_tunnel_down"] == "" || rep.Titles["reboot"] != "" {
		t.Errorf("titles should name only the signatures that ran: %v", rep.Titles)
	}
}
