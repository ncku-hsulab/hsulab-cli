package smbcmd

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	smb2 "github.com/cloudsoda/go-smb2"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
)

// login is one SMB sign-in.
type login struct {
	Domain, User, Password string
}

// share is one shared folder and whether the account may open it.
type share struct {
	Name    string
	Comment string
	Open    bool
}

// dialects in order of preference: SMB 3.1.1 down to 2.1, one per attempt. The library's own list also offers 2.0.2.
var dialects = []uint16{0x0311, 0x0302, 0x0300, 0x0210}

// NTSTATUS values of a refused sign-in (MS-ERREF 2.3.1).
const (
	statusAccessDenied   = 0xC0000022
	statusLogonFailure   = 0xC000006D
	statusAccountLimit   = 0xC000006E
	statusPasswordOld    = 0xC0000071
	statusDisabled       = 0xC0000072
	statusNotSupported   = 0xC00000BB
	statusMustChange     = 0xC0000224
	statusLockedOut      = 0xC0000234
	statusLogonTypeRight = 0xC000015B
)

var errDialect = errors.New("dialect refused")

func errLogin(user string, cause error) *clierr.Error {
	return &clierr.Error{Exit: clierr.ExitAuth, Code: "smb_login_failed", Message: msg.T("login_failed", user), Hint: msg.T("hint_login_failed"), Err: cause}
}

func isLoginError(err error) bool {
	var e *clierr.Error
	return errors.As(err, &e) && e.Code == "smb_login_failed"
}

// listShares signs in to the SMB server and returns its shared folders. It is how a password is checked before it is
// stored anywhere.
func listShares(ctx context.Context, to connectview.Destination, l login) ([]share, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	for _, dialect := range dialects {
		out, err := listWith(ctx, dialect, to, l)
		if !errors.Is(err, errDialect) {
			return out, err
		}
	}
	return nil, &clierr.Error{Exit: clierr.ExitError, Code: "smb_too_old", Message: msg.T("too_old"), Hint: msg.T("hint_too_old")}
}

func listWith(ctx context.Context, dialect uint16, to connectview.Destination, l login) ([]share, error) {
	dialer := &smb2.Dialer{
		Negotiator: smb2.Negotiator{RequireMessageSigning: true, SpecifiedDialect: dialect},
		Initiator:  &smb2.NTLMInitiator{User: l.User, Password: l.Password, Domain: l.Domain},
	}
	// The sign-in runs over the very connection that was proved to reach the machine through Connect.
	conn, err := to.Dial(ctx)
	if err != nil {
		return nil, unreachable(err)
	}
	defer func() { _ = conn.Close() }()
	session, err := dialer.DialConn(ctx, conn, net.JoinHostPort(to.IP, strconv.Itoa(to.Port)))
	if err != nil {
		return nil, signInError(l.User, err)
	}
	session = session.WithContext(ctx)
	defer func() { _ = session.Logoff() }()
	infos, err := session.ListShares()
	if err != nil {
		return nil, &clierr.Error{Exit: clierr.ExitError, Code: "smb_list_failed", Message: msg.T("list_failed"), Hint: msg.T("hint_list_failed"), Err: err}
	}
	var out []share
	for _, info := range infos {
		if info.Type() != smb2.ShareTypeDiskTree || info.IsSpecial() || strings.HasSuffix(info.Name, "$") || !validFolder(info.Name) {
			continue
		}
		out = append(out, share{Name: info.Name, Comment: info.Comment, Open: canOpen(ctx, session, info.Name)})
	}
	return out, ctx.Err()
}

// canOpen reads one entry of the folder: a server lists folders the account may not open.
func canOpen(ctx context.Context, session *smb2.Session, name string) bool {
	tree, err := session.Mount(name)
	if err != nil {
		return false
	}
	defer func() { _ = tree.Umount() }()
	dir, err := tree.WithContext(ctx).Open(".")
	if err != nil {
		return false
	}
	defer func() { _ = dir.Close() }()
	_, err = dir.Readdirnames(1)
	return err == nil || strings.Contains(err.Error(), "EOF")
}

func signInError(user string, err error) error {
	var status *smb2.ResponseError
	if errors.As(err, &status) {
		switch status.Code {
		case statusNotSupported:
			return errDialect
		case statusLogonFailure, statusAccessDenied:
			return errLogin(user, err)
		case statusLockedOut, statusDisabled, statusPasswordOld, statusMustChange, statusAccountLimit, statusLogonTypeRight:
			return &clierr.Error{Exit: clierr.ExitForbidden, Code: "smb_account_refused", Message: msg.T("account_refused", user), Hint: msg.T("hint_account_refused"), Err: err}
		}
	}
	var invalid *smb2.InvalidResponseError
	if errors.As(err, &invalid) {
		if strings.Contains(invalid.Message, "dialect") {
			return errDialect
		}
		if strings.Contains(invalid.Message, "guest") || strings.Contains(invalid.Message, "anonymous") {
			return errLogin(user, err) // the server took a wrong name for a guest
		}
	}
	return unreachable(err)
}

func unreachable(err error) error {
	return &clierr.Error{Exit: clierr.ExitError, Code: "smb_no_answer", Message: msg.T("no_answer"), Hint: msg.T("hint_no_answer"), Err: err}
}
