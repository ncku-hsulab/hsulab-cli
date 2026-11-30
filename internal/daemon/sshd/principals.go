package sshd

import (
	"fmt"
	"io"
	"time"
)

// RunPrincipals is the body of `hsulab ssh principals <user> <keyID>`, the AuthorizedPrincipalsCommand
// that sshd runs as nobody. It writes the allowed principals to out, one per line, and the reason
// code to errOut. It never returns an error to sshd: an empty answer is a refusal.
func RunPrincipals(indexPath, user, keyID string, now time.Time, out, errOut io.Writer) {
	idx, err := ReadIndex(indexPath)
	if err != nil {
		_, _ = fmt.Fprintln(errOut, "hsulabd-principals: index_unavailable")
		return
	}
	accounts, code := Decide(idx, keyID, user, now)
	_, _ = fmt.Fprintln(errOut, "hsulabd-principals:", code)
	for _, a := range accounts {
		_, _ = fmt.Fprintln(out, a)
	}
}
