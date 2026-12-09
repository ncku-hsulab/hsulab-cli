package sshd

import (
	"fmt"
	"io"
	"time"
)

// RunPrincipals is the body of `hsulab ssh principals <user> <keyID> [%C]`, the AuthorizedPrincipalsCommand
// that sshd runs as nobody. endpoint holds sshd's %C words (client address and port, server address and
// port): the tunnel that carried the login is found by them. It writes the allowed principals to out,
// one per line, and the reason code to errOut. It never returns an error to sshd: an empty answer is a
// refusal.
func RunPrincipals(indexPath, tunnelsPath, user, keyID string, endpoint []string, now time.Time, out, errOut io.Writer) {
	idx, err := ReadIndex(indexPath)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "hsulabd-principals: index_unavailable")
		return
	}
	accounts, code := Decide(idx, keyID, user, now, resolveCarrier(tunnelsPath, endpoint))
	_, _ = fmt.Fprintln(errOut, "hsulabd-principals:", code)
	for _, a := range accounts {
		_, _ = fmt.Fprintln(out, a)
	}
}

// resolveCarrier finds the live hsulabd tunnel for sshd's endpoint. Without %C (a drop-in written before
// the endpoint was passed), without a table, or without a matching tunnel, the carrier carries the reason.
func resolveCarrier(tunnelsPath string, endpoint []string) Carrier {
	client, server, ok := ParseEndpoint(endpoint)
	if !ok {
		return Carrier{Reason: ReasonMissingEndpoint}
	}
	table, err := ReadTunnels(tunnelsPath)
	if err != nil {
		return Carrier{Reason: ReasonTunnelsUnavailable}
	}
	entry, reason := FindTunnel(table, client, server)
	if reason != "" {
		return Carrier{Reason: reason}
	}
	return Carrier{Entry: entry}
}
