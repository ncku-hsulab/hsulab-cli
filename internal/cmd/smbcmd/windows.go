package smbcmd

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
)

// winAPI is the part of Windows the mounter uses: Credential Manager and the network drives of this account.
type winAPI interface {
	// credential returns the account stored for a server. Windows never gives such a password back.
	credential(host string) (account string, ok bool)
	storeCredential(host, account, password string) error
	deleteCredential(host string) error
	// drives lists the drive letters in use.
	drives() (map[byte]drive, error)
	// connectDrive connects a drive for this session only.
	connectDrive(letter byte, remote string) error
	disconnectDrive(letter byte) error
	// setRun adds or removes the login connection in the Run key of this account.
	setRun(on bool) error
	runReady() bool
}

// drive is one letter. Remote is empty for a local drive. A remembered drive that is not connected now keeps its letter.
type drive struct {
	remote    string
	connected bool
}

// winError is a Windows system error code.
type winError uint32

func (e winError) Error() string { return "windows error " + strconv.FormatUint(uint64(e), 10) }

const (
	winAccessDenied    winError = 5
	winBadNetPath      winError = 53
	winBadNetName      winError = 67
	winBadPassword     winError = 86
	winSessionConflict winError = 1219
	winNoSuchUser      winError = 1317
	winLogonFailure    winError = 1326
)

// winMounter maps a drive letter per folder. Windows would reconnect a persistent drive at sign-in by itself, with the
// stored password and before hsulabd is up, to whatever answers at the address. The drives are therefore made for the
// session, and the login connection checks the machine first, as on the other systems.
type winMounter struct{ api winAPI }

func (*winMounter) method() string                                  { return "windows" }
func (*winMounter) byAddress() bool                                 { return false }
func (*winMounter) readsBack() bool                                 { return false }
func (*winMounter) preflight(context.Context) error                 { return nil }
func (*winMounter) password(context.Context, *entry) (string, bool) { return "", false }
func (w *winMounter) autostart(on bool) error                       { return w.api.setRun(on) }

func (w *winMounter) autostartReady(*entry) bool { return w.api.runReady() }

func (w *winMounter) mounted(_ context.Context, e *entry) (map[string]string, error) {
	drives, err := w.api.drives()
	if err != nil {
		return nil, err
	}
	found := map[string]string{}
	prefix := strings.ToLower(remotePath(e, ""))
	for letter, d := range drives {
		if name, ok := strings.CutPrefix(strings.ToLower(d.remote), prefix); ok && d.connected {
			found[name] = string(letter) + `:\`
		}
	}
	return found, nil
}

func remotePath(e *entry, name string) string { return `\\` + e.Host + `\` + name }

func (w *winMounter) connect(ctx context.Context, e *entry, password string) (failures, error) {
	account, exists := w.api.credential(e.Host)
	switch {
	case password == "" && !exists:
		return nil, errLogin(e.User, nil)
	case password != "":
		// Windows keeps one account per server, so storing ours would replace the person's own.
		if exists && !e.Credential && !strings.EqualFold(account, e.account()) {
			return nil, &clierr.Error{Exit: clierr.ExitConflict, Code: "credential_exists", Message: msg.T("credential_exists", account, e.Host), Hint: msg.T("hint_credential_exists")}
		}
		if err := w.api.storeCredential(e.Host, e.account(), password); err != nil {
			return nil, errStore(err.Error(), err)
		}
		e.KeepCredential = e.KeepCredential || exists && !e.Credential
		e.Credential = true
	}
	now, err := w.mounted(ctx, e)
	if err != nil {
		return nil, err
	}
	return eachFolder(e.names(), func(name string) error {
		f := e.folder(name)
		if path, ok := now[strings.ToLower(f.Name)]; ok {
			f.Ours = f.Ours && f.Path == path
			f.Path = path
			return nil
		}
		letter, err := w.freeLetter(f)
		if err != nil {
			return err
		}
		if err := w.api.connectDrive(letter, remotePath(e, f.Name)); err != nil {
			return winMountError(e, f.Name, err)
		}
		f.Path, f.Ours = string(letter)+`:\`, true
		return nil
	})
}

// freeLetter keeps the letter the folder had, else takes letters from Z down, as Explorer does.
func (w *winMounter) freeLetter(f *folder) (byte, error) {
	drives, err := w.api.drives()
	if err != nil {
		return 0, err
	}
	if f.Ours && f.Path != "" {
		if _, used := drives[f.Path[0]]; !used {
			return f.Path[0], nil
		}
	}
	for letter := byte('Z'); letter >= 'D'; letter-- {
		if _, used := drives[letter]; !used {
			return letter, nil
		}
	}
	return 0, &clierr.Error{Exit: clierr.ExitConflict, Code: "no_drive_letter", Message: msg.T("no_drive_letter")}
}

func winMountError(e *entry, name string, err error) error {
	var code winError
	if errors.As(err, &code) {
		switch code {
		case winAccessDenied, winBadPassword, winLogonFailure, winNoSuchUser:
			return errLogin(e.User, err)
		case winBadNetName:
			return errNoFolder(name, err)
		case winSessionConflict:
			return &clierr.Error{Exit: clierr.ExitConflict, Code: "other_account_connected", Message: msg.T("other_account", e.Host), Hint: msg.T("hint_other_account"), Err: err}
		case winBadNetPath:
			return unreachable(err)
		}
	}
	return errMount(name, err.Error(), err)
}

func (w *winMounter) disconnect(ctx context.Context, e *entry) error {
	now, err := w.mounted(ctx, e)
	if err != nil {
		return err
	}
	for _, f := range e.Folders {
		if path, ok := now[strings.ToLower(f.Name)]; !ok || !f.Ours || path != f.Path {
			continue
		}
		if err := w.api.disconnectDrive(f.Path[0]); err != nil {
			return errBusy(f.Path, err)
		}
	}
	if account, ok := w.api.credential(e.Host); e.Credential && !e.KeepCredential && ok && strings.EqualFold(account, e.account()) {
		if err := w.api.deleteCredential(e.Host); err != nil {
			return errStore(err.Error(), err)
		}
	}
	return nil
}
