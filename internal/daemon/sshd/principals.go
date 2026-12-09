package sshd

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// RunPrincipals is the body of `hsulab connect ssh principals <user> <keyID> [%C]`, the AuthorizedPrincipalsCommand
// that sshd runs as nobody. endpoint holds sshd's %C words (the two endpoints of the connection): the tunnel that
// carried the login is found by them. It writes the allowed principals to out, one per line, and the reason code to
// errOut. sshd discards errOut, so every answer is also sent to the system log (principalsLog). It never returns an
// error to sshd: an empty answer is a refusal.
func RunPrincipals(indexPath, tunnelsPath, user, keyID string, endpoint []string, now time.Time, out, errOut io.Writer) {
	accounts, code := decidePrincipals(indexPath, tunnelsPath, user, keyID, endpoint, now)
	_, _ = fmt.Fprintln(errOut, "hsulabd-principals:", code)
	principalsLog(code != ReasonActive, principalsLogLine(code, user, keyID, endpoint))
	for _, a := range accounts {
		_, _ = fmt.Fprintln(out, a)
	}
}

// ReasonIndexUnavailable means the helper could not read the principals index.
const ReasonIndexUnavailable = "index_unavailable"

func decidePrincipals(indexPath, tunnelsPath, user, keyID string, endpoint []string, now time.Time) ([]string, string) {
	idx, err := ReadIndex(indexPath)
	if err != nil {
		return nil, ReasonIndexUnavailable
	}
	return Decide(idx, keyID, user, now, resolveCarrier(tunnelsPath, endpoint))
}

// principalsLogLine is the system-log line of one answer: the reason code, the login name, the certificate key ID
// ("userId:grantId:deviceKeyId", identifiers only) and sshd's endpoint words. The values come from the peer, so they
// are quoted: a crafted key ID cannot forge a second line or field.
func principalsLogLine(code, user, keyID string, endpoint []string) string {
	verdict := "refused"
	if code == ReasonActive {
		verdict = "allowed"
	}
	return fmt.Sprintf("certificate login %s: reason=%s user=%s keyId=%s endpoint=%s",
		verdict, code, strconv.Quote(user), strconv.Quote(keyID), strconv.Quote(strings.Join(endpoint, " ")))
}

// principalsLog sends one answer to the operator's log. It is the system log where there is one (journald or syslog,
// tag hsulabd-principals, facility auth: `journalctl -t hsulabd-principals`); tests replace it.
var principalsLog = systemLog

// resolveCarrier finds the live hsulabd tunnel for sshd's endpoint. Without %C (a drop-in written before
// the endpoint was passed), without a table, or without a matching tunnel, the carrier carries the reason.
func resolveCarrier(tunnelsPath string, endpoint []string) Carrier {
	a, b, ok := ParseEndpoint(endpoint)
	if !ok {
		return Carrier{Reason: ReasonMissingEndpoint}
	}
	table, err := ReadTunnels(tunnelsPath)
	if err != nil {
		return Carrier{Reason: ReasonTunnelsUnavailable}
	}
	entry, reason := FindTunnel(table, a, b)
	if reason != "" {
		return Carrier{Reason: reason}
	}
	return Carrier{Entry: entry}
}
