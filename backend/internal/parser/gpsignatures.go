// Package parser: gpsignatures.go is the GlobalProtect agent half of the
// signature catalogue in logsignatures.go.
//
// Each pattern was run against a real macOS 6.3.3 collection, and several of
// the obvious spellings had to be narrowed because they matched healthy lines:
//
//   - "does not exist" matched 753 routine file and registry probes;
//   - "IPSec anti-replay statistics" is logged at every teardown, normally
//     with both counts at zero;
//   - "captive portal" is mostly the detector reporting that there is none;
//   - OPSWAT errors -11 and -12 only say a product lacks an optional method;
//   - <passwd> elements are present but masked with asterisks.
//
// Signatures for Windows, Linux and iOS wording come from published
// descriptions of those messages and have not been seen in a sample.
package parser

import (
	"bytes"
	"encoding/binary"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// The areas findings are filed under.
const (
	gpAreaService = "Service & installation"
	gpAreaNetwork = "Network & DNS"
	gpAreaPortal  = "Portal & gateway"
	gpAreaAuth    = "Authentication"
	gpAreaCert    = "Certificates & TLS"
	gpAreaTunnel  = "Tunnel & adapter"
	gpAreaSplit   = "Split tunnel & DNS steering"
	gpAreaHIP     = "HIP"
	gpAreaProxy   = "Explicit proxy & log upload"
	gpAreaData    = "Sensitive data"
)

// gpLogs matches the named logs and their rotations, at any depth.
func gpLogs(names ...string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(?:^|/)(?:` + strings.Join(names, "|") + `)(?:\.\d+)?\.(?:log|txt)(?:\.old|\.\d+)?$`)
}

var (
	gpsLog     = gpLogs("PanGPS")
	gpaLog     = gpLogs("PanGPA")
	gpBothLogs = gpLogs("PanGPS", "PanGPA")
	gpEventLog = gpLogs("pan_gp_event")
	gpHipLogs  = gpLogs("PanGpHip", "PanGpHipMp")
	gpInstall  = gpLogs("PanGPInstall", "PanGPMsi", "PanGPUpdater", "PanGPUninstall")
	gpDrvLogs  = gpLogs("PanGPInstall", "PanGPMsi", "debug_drv", `setupapi\.(?:app|dev)`)
	gpMacExt   = gpLogs("PanNExt", "gpsplit")
	gpProxyLog = gpLogs("PanProxyAgent")
	gpSnapshot = gpLogs("ProcessInfo", "DriverInfo", "Systeminfo", "NetStat", "IpConfig", "RoutePrint", "DNS", "Proxy")
	gpCrashRe  = regexp.MustCompile(`(?:^|/)(?:PanGPS|PanGPA|GlobalProtect)[^/]*\.(?:ips|crash)$`)
	gpCrashTs  = regexp.MustCompile(`"timestamp"\s*:\s*"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})`)
)

func init() { logSignatures = append(logSignatures, gpSignatures...) }

var gpSignatures = []LogSignature{

	/* ---------- service, agent and installation ---------- */
	{
		ID: "gp_crash", Area: gpAreaService, Title: "GlobalProtect process crashed", Severity: "critical",
		Why:    "The operating system wrote a crash report for a GlobalProtect process. Any tunnel it held went down with it.",
		Next:   "Send the crash report to support, with the app version. Check other endpoint security products for injected libraries.",
		PathRe: gpCrashRe,
		Re:     regexp.MustCompile(`"termination"\s*:\s*\{.*"indicator"`),
	},
	{
		ID: "gp_components", Area: gpAreaService, Title: "App component missing or corrupted", Severity: "warning",
		Why:    "The service could not load or validate one of its own files, or could not find the app or the user's desktop session.",
		Next:   "Reinstall the app and confirm endpoint security has not quarantined any of its files.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`load resurce dll failed|Failed to get active PanGPA or explorer pid|file is not signed or corrupted`),
	},
	{
		ID: "gp_drbg", Area: gpAreaService, Title: "Crypto self-test failed at start-up", Severity: "low",
		Why: "The FIPS random-number self-test failed as the service started. In the sample collection this " +
			"appeared at every start and the tunnel still came up, so it matters only if the service then stops.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`DRBG selftest: FAILED`),
	},
	{
		ID: "gp_install", Area: gpAreaService, Title: "Install or upgrade failed", Severity: "critical",
		Why: "The installer or updater failed. Transparent upgrades loop when they run as a standard user, " +
			"and signature checks fail when the temp path has non-ASCII characters.",
		Next:   "Install the package with administrator rights, or deploy it through your management tool.",
		PathRe: gpLogs("PanGPInstall", "PanGPMsi", "PanGPUpdater", "PanGPUninstall", "PanGPS", "PanGPA"),
		Re:     regexp.MustCompile(`(?i:MSI installer execution failed|file did not signed by us)|error 3\b.*(?i:pangpa\.exe)|(?i:pangpa\.exe).*error 3\b`),
	},
	{
		ID: "gp_msi_abort", Area: gpAreaService, Title: "Windows Installer action failed", Severity: "warning",
		Why:    `"Return value 3" is how Windows Installer marks the action that aborted an install. The cause is in the lines just above it.`,
		PathRe: gpInstall,
		Re:     regexp.MustCompile(`Return value 3\b`),
	},
	{
		ID: "gp_driver_install", Area: gpAreaService, Title: "GlobalProtect driver problem", Severity: "warning",
		Why:    "A GlobalProtect driver (gpfltdrv.sys or pangpd.sys) could not be installed or copied, often because an older copy is still loaded.",
		Next:   "Reboot to release the old driver, then reinstall.",
		PathRe: gpDrvLogs,
		Re:     regexp.MustCompile(`(?i)(?:gpfltdrv|pangpd).*(?:fail|error|conflict)|(?:fail|error|conflict).*(?:gpfltdrv|pangpd)`),
	},
	{
		ID: "gp_wmi", Area: gpAreaService, Title: "Windows WMI is broken", Severity: "warning",
		Why:    "The agent reads adapter and HIP data through WMI. When WMI is corrupted, adapter setup and HIP collection both fail.",
		Next:   "Run winmgmt /verifyrepository on the endpoint.",
		PathRe: gpLogs("PanGPS", "PanGPA", "PanGpHip", "PanGpHipMp", "ProcessInfo", "DriverInfo", "Systeminfo"),
		Re:     regexp.MustCompile(`ConnectServer failed with error code|ERROR:\s*Description = Invalid class`),
	},
	{
		ID: "gp_cbl", Area: gpAreaService, Title: "Connect Before Logon or OS login error", Severity: "info",
		Why:     "The logon-screen component reported a failure. This is a broad match, so read the line itself.",
		PathRe:  gpLogs("PanPlapProvider", "LogonUI", "gplogin"),
		Re:      regexp.MustCompile(`(?i)\b(?:failed|failure|error)\b`),
		Exclude: regexp.MustCompile(`(?i)no error|error(?: code)?\s*[:=]?\s*0\b`),
	},
	{
		ID: "gp_adem", Area: gpAreaService, Title: "ADEM endpoint agent error", Severity: "info",
		Why:     "The Autonomous DEM agent logged an error. It affects experience monitoring, not the tunnel. This is a broad match.",
		PathRe:  gpLogs("palo_alto_networks_dem_agent"),
		Re:      regexp.MustCompile(`(?i)\b(?:error|fatal)\b`),
		Exclude: regexp.MustCompile(`(?i)no error|error(?: code)?\s*[:=]?\s*0\b`),
	},
	{
		ID: "gp_diag", Area: gpAreaService, Title: "Diagnostic test failed", Severity: "info",
		Why:    "The end-to-end diagnostics behind \"Report an Issue\" recorded a failure. This is a broad match.",
		PathRe: gpLogs(`pan_gp_trb\w*`, "pan_gp_diag"),
		Re:     regexp.MustCompile(`(?i)\b(?:failed|failure|unreachable)\b`),
	},

	/* ---------- reachability, DNS, captive portal ---------- */
	{
		ID: "gp_unreachable", Area: gpAreaNetwork, Title: "Portal or gateway unreachable", Severity: "critical",
		Why: "The app told the user that the portal or gateway could not be reached. Certificate and HIP " +
			"errors within the same second are usually a consequence of this.",
		Next:   "Test TCP 443 to the address from the same network, then look for the connection under Monitor > Logs > Traffic.",
		PathRe: gpEventLog,
		Re:     regexp.MustCompile(`network connection is unreachable or the (?:gateway|portal) is unresponsive|No Network Connectivity`),
	},
	{
		ID: "gp_tcp_connect", Area: gpAreaNetwork, Title: "TCP connection failed", Severity: "warning",
		Why:    "A connection to the portal or gateway did not open. The socket error says whether it was refused, timed out or had no route.",
		Next:   "Check the client's route to that address, then the firewall traffic log.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`Failed to connect to \S+ on \d+ with return value|connect failed with \d+ seconds timeout|No Network Connectivity`),
	},
	{
		ID: "gp_dns", Area: gpAreaNetwork, Title: "DNS lookup failed", Severity: "warning",
		Why:    "The endpoint could not resolve a name it needed, so the portal or gateway could not be contacted.",
		Next:   "Compare the DNS servers in DNS.txt or IpConfig.txt with what the network should be handing out.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`DnsQuery returns 1460\b|getaddrinfo failed|gethostbyname.*failed`),
	},
	{
		ID: "gp_ihd", Area: gpAreaNetwork, Title: "Internal host detection lookup failed", Severity: "info",
		Why: "The reverse lookup that decides whether the endpoint is on the internal network failed: 9003 is a " +
			"name mismatch, 9852 no DNS servers, -65554 no PTR record. That is expected away from the office. " +
			"On the internal network it makes the app connect to an external gateway.",
		Next:   "If the user was in the office, check the PTR record for the internal host detection address.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`DnsQuery returns (?:9003|9852|-65554)\b|DNS reverse lookup response error -?\d+`),
	},
	{
		ID: "gp_captive", Area: gpAreaNetwork, Title: "Captive portal in the way", Severity: "warning",
		Why:    "The network wanted a browser sign-in before allowing traffic, so GlobalProtect could not connect until the user completed it.",
		PathRe: gpLogs("PanGPS", "PanGPA", "pan_gp_event", "pan_cp_events", "pan_gpa_cp_event"),
		Re:     regexp.MustCompile(`(?i)captive portal is detected|connect to captive portal.*failed`),
	},
	{
		ID: "gp_503", Area: gpAreaNetwork, Title: "HTTP 503 instead of a portal reply", Severity: "warning",
		Why:    "Something answered 503 in place of the portal or gateway. URL filtering block pages look like this.",
		Next:   "Check Monitor > Logs > URL Filtering for the portal's address.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`HTTP/1\.[01] 503\b`),
	},
	{
		ID: "gp_dpapi", Area: gpAreaNetwork, Title: "Portal config could not be encrypted", Severity: "warning",
		Why:    "Windows DPAPI refused to encrypt the saved portal config. This happens when no writable domain controller is reachable.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`encrypt memory failed with error`),
	},

	/* ---------- portal, gateway, licensing ---------- */
	{
		ID: "gp_portal_config", Area: gpAreaPortal, Title: "Portal config missing or not matched", Severity: "critical",
		Why:    "The portal does not exist at that address, or has no agent config matching this user, OS or group.",
		Next:   "Check the portal's Agent config selection criteria, and gpsvc.log (appweb3-sslvpn.log before 10.2) for the match it made.",
		PathRe: gpLogs("PanGPS", "PanGPA", "pan_gp_event"),
		Re:     regexp.MustCompile(`GlobalProtect portal does not exist|No portal configuration|Matching client config not found|Cached portal configuration is tampered`),
	},
	{
		ID: "gp_invalid_portal", Area: gpAreaPortal, Title: "App reports an invalid portal", Severity: "info",
		Why: "The service gave the app the portal status \"Invalid portal\". It repeats with every status " +
			"message, so the count is not a number of failures. It is also shown briefly before a sign-in completes.",
		PathRe: gpLogs("PanGPA", "pan_gp_event"),
		Re:     regexp.MustCompile(`<portal-status>Invalid portal<|portal status is Invalid portal`),
	},
	{
		ID: "gp_region", Area: gpAreaPortal, Title: "Gateway ruled out by region", Severity: "warning",
		Why:    "A gateway scored a negative priority because the client's region does not match the regions it is configured for, so it is never tried.",
		Next:   "Compare the client's source region with the gateway's Source Region in the portal agent config.",
		PathRe: gpLogs("PanGPS", "pan_gp_event"),
		Re:     regexp.MustCompile(`priority is -\d|region does not match|regionCode is empty|do not set region code while tunnel is on`),
	},
	{
		ID: "gp_manual_gw", Area: gpAreaPortal, Title: "Manually chosen gateway not found", Severity: "warning",
		Why:    "The gateway the user picked could not be resolved to an address. A leading space in its configured name causes this.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Cannot retrieve gateway ip while processing manual set gateway`),
	},
	{
		ID: "gp_license", Area: gpAreaPortal, Title: "Gateway licence invalid", Severity: "warning",
		Why:    "The gateway reported no GlobalProtect licence, which disables HIP checks, mobile clients and other subscription features.",
		Next:   "Check Device > Licenses on the gateway.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`gateway license status changed to invalid|<license>no</license>`),
	},
	{
		ID: "gp_http413", Area: gpAreaPortal, Title: "Request too large (HTTP 413)", Severity: "warning",
		Why:    "The firewall rejected the request as too large, which happens when the client's User-Agent is over 256 characters.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`status code\s*=\s*413\b`),
	},
	{
		ID: "gp_gw_logout", Area: gpAreaPortal, Title: "Gateway ended the session", Severity: "warning",
		Why:    "The gateway told the client to log out. Prisma Access does this when it scales in; an administrator or session limit can too.",
		Next:   "Look for the logout reason under Monitor > Logs > GlobalProtect.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Received logout command from gateway`),
	},
	{
		ID: "gp_rediscover", Area: gpAreaPortal, Title: "Rediscovery forced by an invalid gateway cookie", Severity: "warning",
		Why:    "The app restarted network discovery because the gateway rejected its cookie. Duplicate internal gateway entries cause this repeatedly.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Set network discover event because of invalid gateway auth cookie`),
	},

	/* ---------- authentication ---------- */
	{
		ID: "gp_auth_failed", Area: gpAreaAuth, Title: "Authentication failed", Severity: "warning",
		Why: "The portal or gateway rejected the credentials or cookie. \"auth-failed-invalid-cookie\" means a saved " +
			"cookie was refused, and the app normally follows it with a fresh sign-in.",
		Next:   "Match the time in authd.log and Monitor > Logs > GlobalProtect for the server's reason.",
		PathRe: gpLogs("PanGPS", "PanGPA", "pan_gp_event"),
		Re:     regexp.MustCompile(`Private header is auth-failed|portal status is User authentication failed|Invalid user auth cookie`),
	},
	{
		ID: "gp_no_cookie", Area: gpAreaAuth, Title: "No saved authentication cookie", Severity: "low",
		Why:    "There was no stored cookie to reuse, so the user has to sign in. Normal on first use or after a cookie is cleared.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Unserialized empty cookie|Auth cookie does not exist`),
	},
	{
		ID: "gp_saml", Area: gpAreaAuth, Title: "SAML sign-in failed", Severity: "warning",
		Why:    "The SAML exchange with the identity provider did not complete.",
		Next:   "Check authd.log for the assertion and the identity provider's own sign-in log.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`saml auth failed`),
	},
	{
		ID: "gp_cas", Area: gpAreaAuth, Title: "No reusable SAML session", Severity: "low",
		Why:    "There was no valid cached sign-in, so the app goes on to show the SAML prompt. Seen repeatedly, it means users are being asked to sign in more often than intended.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Return false for saml/cas auth`),
	},
	{
		ID: "gp_user_changed", Area: gpAreaAuth, Title: "Username changed during sign-in", Severity: "info",
		Why:    "The username from SAML differs from the one already in use, usually the client certificate's. A mismatch can fail group or config matching.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`Update user name from (.+) to (.+?)\s*$`),
		Skip:   func(m []string) bool { return strings.EqualFold(m[1], m[2]) },
	},
	{
		ID: "gp_prelogin", Area: gpAreaAuth, Title: "Portal or gateway pre-login failed", Severity: "warning",
		Why: "The first exchange with the portal or gateway failed. Error 12044 means it asked for a client certificate. " +
			"Before logon, that can mean Windows signed the user in before the machine certificate was used.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Failed to pre-login to the (?:portal|gateway)`),
	},
	{
		ID: "gp_passcode", Area: gpAreaAuth, Title: "Disable passcode rejected", Severity: "info",
		Why:    "Someone tried to disable GlobalProtect and the passcode did not match. It also fails before the portal config has been received.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`CheckPasscode\s*(?:- passcode mismatch|failed)`),
	},

	/* ---------- certificates and TLS ---------- */
	{
		ID: "gp_server_cert", Area: gpAreaCert, Title: "Server certificate not trusted", Severity: "critical",
		Why: "The portal or gateway certificate could not be verified. If it comes within a second of an unreachable or " +
			"\"Network is unreachable\" error, suspect the network first: the check cannot finish without a connection.",
		Next:   "Confirm the full chain is served and its root is trusted on the endpoint. On macOS, validity over 825 days is rejected.",
		PathRe: gpLogs("PanGPS", "PanGPA", "pan_gp_event", "PanProxyAgent"),
		Re: regexp.MustCompile(`Could not verify the server certificate of the|Server certificate verification failed|` +
			`CSSMERR_TP_(?:NOT_TRUSTED|CERT_SUSPENDED)|\bINVALID_CA\b`),
		// both programs echo the message shown to the user; the event log has it
		Exclude: regexp.MustCompile(`<error>|(?:Show Gateway|Still in retry)`),
	},
	{
		ID: "gp_private_ca", Area: gpAreaCert, Title: "Certificate chain not verified by the app", Severity: "low",
		Why: "The app's own check could not verify the chain, typically because it ends in a private root. In the " +
			"sample collection this came from probing each gateway's speed, and the connection carried on.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Unable to verify server cert`),
	},
	{
		ID: "gp_ca_file", Area: gpAreaCert, Title: "No saved CA file to check against", Severity: "low",
		Why: "The app has no stored portal CA file, so it falls back to the system trust store. In the sample " +
			"collection the connection carried on after every one of these.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Failed to X509_LOOKUP_load_file`),
	},
	{
		ID: "gp_tls", Area: gpAreaCert, Title: "TLS handshake failed", Severity: "warning",
		Why:    "TLS negotiation stopped before a session was set up: a protocol or cipher mismatch, or a device in the path interfering.",
		Next:   "Compare the SSL/TLS service profile with what the client offers, and check for decryption in the path.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`SSL_connect:error in|WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR`),
	},
	{
		ID: "gp_client_cert", Area: gpAreaCert, Title: "No usable client certificate", Severity: "info",
		Why: "No client certificate passed the checks: none found, wrong key usage or OID, or revocation could not be " +
			"checked. Harmless unless the portal or gateway requires one; in the sample collection sign-in still succeeded.",
		Next:   "Check the certificate profile on the firewall, and sslmgr.log for CRL and OCSP results.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`Client cert usage check failed|SecItemCopyMatching failed|No mechanism to check cert revocation`),
		// one failure is logged three times over
		Exclude: regexp.MustCompile(`Client cert error detail is|m_errorDetails is`),
	},
	{
		ID: "gp_client_cert_asked", Area: gpAreaCert, Title: "Server asked for a client certificate", Severity: "low",
		Why:    "The server requires a client certificate and the app went to look for one. Only a problem if the connection then fails.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED`),
	},

	/* ---------- adapter and tunnel ---------- */
	{
		ID: "gp_adapter", Area: gpAreaTunnel, Title: "Virtual adapter could not start", Severity: "critical",
		Why:    "The GlobalProtect network adapter is missing or would not start, so no tunnel can be built. Users see it stuck on connecting.",
		Next:   "Look for the PANGP adapter in Device Manager and reinstall the app if it is missing.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Failed to find PANGP virtual adapter|EnableVIF failed|StartDriver.*(?i:fail)`),
	},
	{
		ID: "gp_adapter_ip", Area: gpAreaTunnel, Title: "Adapter address or route error", Severity: "warning",
		Why:    "Windows would not release the adapter's address, or the default route could not be read.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`IpReleaseAddress failed|Failed to get default route entry`),
	},
	{
		ID: "gp_tunnel_down", Area: gpAreaTunnel, Title: "Tunnel dropped", Severity: "critical",
		Why: "The tunnel failed: either packets could not be sent, or the gateway stopped answering keepalives. Many " +
			"drops close together are a loop, where the tunnel is restored and fails again at once.",
		Next: "Look at what changed just before the first drop. For keepalive timeouts, check the gateway's dataplane " +
			"and whether UDP 4501 is blocked in the path.",
		PathRe: gpEventLog,
		Re:     regexp.MustCompile(`Tunnel is down due to (?:packet sending failure|keep-?alive timeout)|VPN timeout due to keepalive`),
	},
	{
		ID: "gp_net_change", Area: gpAreaTunnel, Title: "Tunnel dropped by a network change", Severity: "warning",
		Why:    "The endpoint changed network, such as Wi-Fi to wired or waking from sleep, and the tunnel went down with it.",
		PathRe: gpEventLog,
		Re:     regexp.MustCompile(`Tunnel is down due to network change`),
	},
	{
		ID: "gp_keepalive", Area: gpAreaTunnel, Title: "Gateway stopped answering keepalives", Severity: "critical",
		Why:    "Keepalives went unanswered until the app gave up on the tunnel. Packets are being lost between the client and the gateway.",
		Next:   "Check rasmgr.log and tund.log on the gateway for the same time.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`(?i)Too many outstanding keepalive|no response from GP gateway, disconnect tunnel`),
	},
	{
		ID: "gp_no_retry", Area: gpAreaTunnel, Title: "Tunnel not retried", Severity: "warning",
		Why:    "The tunnel dropped and automatic retry is turned off, so the user stays disconnected until they reconnect.",
		PathRe: gpLogs("PanGPS", "pan_gp_event"),
		Re:     regexp.MustCompile(`No tunnel retry since it is disabled`),
	},
	{
		ID: "gp_gw_in_tunnel", Area: gpAreaTunnel, Title: "Gateway routed through a tunnel interface", Severity: "critical",
		Why: "The route to the gateway's own address points into a tunnel interface, so the encrypted packets have no " +
			"way out and the tunnel drops. It follows a network change that leaves old routes behind, or a second VPN.",
		Next:   "Check RoutePrint.txt for the gateway's address, and for any other VPN client running.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Gateway routed through virtual interface`),
	},
	{
		ID: "gp_send_failed", Area: gpAreaTunnel, Title: "Tunnel packets could not be sent", Severity: "warning",
		Why: "The operating system refused to send tunnel traffic. \"Network is unreachable\" is a missing route; " +
			"10022 on Windows is a socket closed by the system or by security software.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`\bsend(?:\(\d+\))? failed: ?-?\d+`),
	},
	{
		ID: "gp_oversized", Area: gpAreaTunnel, Title: "Oversized tunnel packet received", Severity: "warning",
		Why:    "A packet larger than the receive buffer arrived (error 10040) and was dropped. Suspect the MTU on the path.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`tunnel receive failed with error 10040\b`),
	},
	{
		ID: "gp_replay", Area: gpAreaTunnel, Title: "IPSec replay check dropped packets", Severity: "warning",
		Why:    "Packets arrived too far out of order, or twice, and were discarded. The path is reordering or duplicating traffic.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`replay check failed|anti-replay statistics:.*count [1-9]`),
	},
	{
		ID: "gp_slow_link", Area: gpAreaTunnel, Title: "Sends needed retries", Severity: "low",
		Why:    "Data went out only after several attempts, which points to a congested or slow link.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`send\(.*success with .*\btries|SSL_write.*retry`),
	},
	{
		ID: "gp_route_skip", Area: gpAreaTunnel, Title: "Route change ignored", Severity: "low",
		Why: "A route changed but the app kept its current connection. Usually harmless; relevant if a wired link was " +
			"added while Wi-Fi stayed up and traffic then went the wrong way.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Detected route change, but skip network discovery`),
	},
	{
		ID: "gp_drv_send", Area: gpAreaTunnel, Title: "Adapter driver could not pass packets", Severity: "low",
		Why:    "The adapter driver had no working service or tunnel to hand packets to. Expected while a tunnel is down.",
		PathRe: gpLogs("debug_drv"),
		Re:     regexp.MustCompile(`Send packet callback func fails`),
	},

	/* ---------- split tunnel and DNS steering ---------- */
	{
		ID: "gp_split_dns", Area: gpAreaSplit, Title: "DNS request could not be steered", Severity: "warning",
		Why:    "Split-tunnel DNS handling met a packet it could not parse. Other network filters, such as Intel Connectivity Network Service, cause this.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`HandleDnsCallback: failed to parse dns req`),
	},
	{
		ID: "gp_split_reject", Area: gpAreaSplit, Title: "Local DNS answered with NXDOMAIN", Severity: "info",
		Why:    "Split DNS deliberately rejected a query on the local resolver so it would go through the tunnel. A problem only if the name should resolve locally.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`EnforceSplitDns.*reply no such name = 1\b|return reject DNS now`),
	},
	{
		ID: "gp_non_tunnel_src", Area: gpAreaSplit, Title: "Packet from a non-tunnel address discarded", Severity: "warning",
		Why:    "Traffic entered the tunnel with the wrong source address. The gateway's own address in the split-tunnel include list does this.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`Received an IP packet with a non-tunnel source IP`),
	},
	{
		ID: "gp_conflict_service", Area: gpAreaSplit, Title: "Conflicting network software running", Severity: "warning",
		Why:    "A network-optimising service known to interfere with GlobalProtect's traffic steering was present when the logs were collected.",
		Next:   "Disable that service and test again.",
		PathRe: gpSnapshot,
		Re:     regexp.MustCompile(`(?i)KillerNetworkService|Killer Network Service|ExpressConnect Network Service|Intel.{0,6}Connectivity Network Service`),
	},
	{
		ID: "gp_mac_ext", Area: gpAreaSplit, Title: "macOS network extension lost contact", Severity: "warning",
		Why: "The system extension that steers split-tunnel traffic could not talk to the service. A few around a service " +
			"restart are normal; continuing ones mean split tunnelling is not working.",
		Next:   "Check systemextensionsctl.txt shows the GlobalProtect extension as activated and enabled.",
		PathRe: gpLogs("PanNExt", "gpsplit", "PanGPA"),
		Re:     regexp.MustCompile(`system ext connector connect failed|ne ipc send failed|Did not receive system ext keepalive`),
	},
	{
		ID: "gp_mac_ext_dns", Area: gpAreaSplit, Title: "Split-tunnel DNS reply timed out", Severity: "warning",
		Why:    "The network extension waited for the service to handle a DNS reply and gave up, so the lookup stalled for the user.",
		PathRe: gpMacExt,
		Re:     regexp.MustCompile(`GPLOCK_CMD_DNS_RESP_PACKET timeout`),
	},

	/* ---------- HIP ---------- */
	{
		ID: "gp_hip_send", Area: gpAreaHIP, Title: "HIP report not delivered", Severity: "warning",
		Why:    "The host report did not reach the gateway, so policy that depends on HIP may block the user even though the device complies.",
		Next:   "Compare with Monitor > Logs > HIP Match, and useridd.log on the gateway.",
		PathRe: gpsLog,
		Re:     regexp.MustCompile(`SendHipReportToGateway.*returns FALSE|has not logged into gateway.*Skip sending hip report`),
	},
	{
		ID: "gp_opswat", Area: gpAreaHIP, Title: "Security product could not be checked", Severity: "warning",
		Why: "OPSWAT, which gathers the HIP data, failed to query a product. That product's attributes may be missing " +
			"or wrong in the report. Errors saying only that a check is unsupported (-11, -12) are left out.",
		PathRe:  gpHipLogs,
		Re:      regexp.MustCompile(`(?i)Opswat Error\s*\(-?\d+\)`),
		Exclude: regexp.MustCompile(`(?i)Opswat Error\s*\(-1[12]\)`),
	},

	/* ---------- explicit proxy and log upload ---------- */
	{
		ID: "gp_proxy", Area: gpAreaProxy, Title: "Explicit proxy cannot work", Severity: "warning",
		Why:    "The proxy agent could not download its PAC file or could not verify the proxy's certificate, so proxied traffic fails.",
		PathRe: gpProxyLog,
		Re:     regexp.MustCompile(`(?i)pac file download failed|ssl cert verify error`),
	},
	{
		ID: "gp_proxy_error", Area: gpAreaProxy, Title: "Proxy agent error", Severity: "low",
		Why:     "The proxy agent logged a line at error level. \"Fail to clean up\" as it stops is harmless.",
		PathRe:  gpProxyLog,
		Re:      regexp.MustCompile(`^\s*\(P\d+-T\d+\)error`),
		Exclude: regexp.MustCompile(`(?i)pac file download failed|ssl cert verify error`),
	},
	{
		ID: "gp_upload", Area: gpAreaProxy, Title: "\"Report an Issue\" upload problem", Severity: "info",
		Why:    "Logs could not be uploaded to the logging service, or its client certificate was not available. This does not affect the tunnel.",
		PathRe: gpsLog,
		Re: regexp.MustCompile(`CdlApi: failed to get cdl server url|TSLog: pan_gp_trb\.log not found|` +
			`PanHttp: matched client cert not found|Failed to export CDL client cert|\berror=12030\b`),
	},

	/* ---------- sensitive data ---------- */
	{
		ID: "gp_secret", Area: gpAreaData, Title: "Password readable in the logs", Severity: "critical",
		Why: "A password or passcode field holds a value that is not masked, so anyone with this bundle may be able to " +
			"read it. The value is hidden here but not in the log file.",
		Next:   "Change that password, limit who has the bundle, and update the app. Avoid collecting at Dump level.",
		PathRe: gpBothLogs,
		Re:     regexp.MustCompile(`<(?:passwd|password|passcode)>[^<]*[^<*\s][^<]*</|[?&](?:passwd|password)=[^&\s*]+`),
		Redact: regexp.MustCompile(`(<(?:passwd|password|passcode)>|[?&](?:passwd|password)=)[^<&\s]*[^<&]*`),
	},
}

// gpLineTime reads the timestamp of an agent log line in the form findings
// show.
func gpLineTime(line string) string {
	t, _, ok := gpTraceParts(line)
	if !ok {
		if m := gpDrvLineRe.FindStringSubmatch(line); m != nil {
			t, ok = parseGPTime(m[1], m[2])
		}
	}
	if !ok {
		return ""
	}
	return t.Format(time.DateTime)
}

// gpMessage returns an agent log line without its process, time and severity
// prefix, or the line unchanged when it is not one.
func gpMessage(line string) string {
	if _, msg, ok := gpTraceParts(line); ok {
		return msg
	}
	if m := gpDrvLineRe.FindStringSubmatch(line); m != nil {
		return m[6]
	}
	return line
}

const maxUTF16Bytes = 64 << 20

// decodeUTF16 converts a file with a UTF-16 byte order mark to UTF-8 and
// passes anything else through. Windows Installer writes its logs that way.
func decodeUTF16(r io.Reader) io.Reader {
	bom := make([]byte, 2)
	n, _ := io.ReadFull(r, bom)
	var order binary.ByteOrder
	switch {
	case n == 2 && bom[0] == 0xff && bom[1] == 0xfe:
		order = binary.LittleEndian
	case n == 2 && bom[0] == 0xfe && bom[1] == 0xff:
		order = binary.BigEndian
	default:
		return io.MultiReader(bytes.NewReader(bom[:n]), r)
	}
	raw, _ := io.ReadAll(io.LimitReader(r, maxUTF16Bytes))
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = order.Uint16(raw[2*i:])
	}
	return strings.NewReader(string(utf16.Decode(units)))
}
