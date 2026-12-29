package smbcmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/api"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/connectview"
)

// deps is everything setup, status and uninstall touch. Tests replace the parts that reach the system.
type deps struct {
	f       *cmdutil.Factory
	network connectview.Network
	view    func(ctx context.Context, only string) (connectview.View, error)
	shares  func(ctx context.Context, to connectview.Destination, l login) ([]share, error)
	// signIn gets a Portal sign-in when a person is there to do it. Only commands that ask anyway call it.
	signIn    func(ctx context.Context) error
	accounts  func(ctx context.Context, machineID string) []account
	secret    func(ctx context.Context, prompt string) (string, error)
	readable  func(path string) error
	join      func(ctx context.Context) error
	mount     mounter
	statePath string
}

// account is a sign-in the Portal knows for one machine. It fills in the form; it never carries a password.
type account struct {
	Service     string          `json:"service"`
	Username    string          `json:"username"`
	PasswordURL string          `json:"passwordUrl"`
	Folders     []accountFolder `json:"folders"`
}

type accountFolder struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Access      string `json:"access"`
}

// portalAccounts asks the Portal which account the person has on a machine. Most machines have none, and an older
// Portal does not know the question: every failure means "nothing to fill in".
func portalAccounts(f *cmdutil.Factory) func(context.Context, string) []account {
	return func(ctx context.Context, machineID string) []account {
		client, err := f.Portal()
		if err != nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		var out struct {
			Accounts []account `json:"accounts"`
		}
		req := api.Request{Method: http.MethodGet, Path: "/api/v1/me/machine-accounts/" + url.PathEscape(machineID)}
		if client.Do(ctx, req, &out) != nil {
			return nil
		}
		return slices.DeleteFunc(out.Accounts, func(a account) bool { return a.Service != "smb" || !validAccount(a.Username) })
	}
}

// Folder states and overall results in the JSON output.
const (
	actionInstalled = "installed"
	actionUpdated   = "updated"
	actionUnchanged = "unchanged"
	actionRemoved   = "removed"
	actionNone      = "not_installed"
	actionStatus    = "status"
)

// Report is the result of setup, status and uninstall for one machine.
type Report struct {
	Action    string         `json:"action"`
	Machine   string         `json:"machine"`
	MachineID string         `json:"machineId,omitempty"`
	Host      string         `json:"host,omitempty"`
	Username  string         `json:"username,omitempty"`
	Autostart bool           `json:"autostart"`
	Folders   []FolderReport `json:"folders"`
	// Problem is what keeps a folder from working, with the next step.
	Problem *Problem `json:"problem,omitempty"`
}

// FolderReport is one shared folder on this computer.
type FolderReport struct {
	Name    string `json:"name"`
	Path    string `json:"path,omitempty"`
	Mounted bool   `json:"mounted"`
}

// Problem is a failure in a report.
type Problem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

func problemOf(err error) *Problem {
	e := clierr.AsError(err)
	return &Problem{Code: e.Code, Message: e.Error(), Hint: e.Hint}
}

func (d *deps) report(ctx context.Context, action string, e *entry) Report {
	now, _ := d.mount.mounted(ctx, e)
	r := Report{
		Action: action, Machine: e.Machine, MachineID: e.MachineID, Host: e.Host, Username: e.account(),
		Autostart: e.Autostart, Folders: []FolderReport{},
	}
	for _, f := range e.Folders {
		path, ok := now[strings.ToLower(f.Name)]
		r.Folders = append(r.Folders, FolderReport{Name: f.Name, Path: cmp.Or(path, f.Path), Mounted: ok})
	}
	return r
}

type setupOptions struct {
	username      string
	passwordStdin bool
	once          bool
}

// verify proves that the SMB port of the machine with this ID can be used from here. Every path that signs in, mounts
// or opens a folder starts with it.
func (d *deps) verify(ctx context.Context, ref string) (connectview.Destination, error) {
	view, err := d.view(ctx, ref)
	if err != nil {
		return connectview.Destination{}, err
	}
	return d.network.Verify(ctx, view, ref, smbPort)
}

// hostFor is what the mount names: the verified address, or the name proved to lead to it.
func (d *deps) hostFor(to connectview.Destination) string {
	if d.mount.byAddress() {
		return to.IP
	}
	return to.Host
}

// target is verify for a person: a computer that has not joined Connect is offered to.
func (d *deps) target(ctx context.Context, ref string) (connectview.Destination, error) {
	if err := d.signIn(ctx); err != nil {
		return connectview.Destination{}, err
	}
	to, err := d.verify(ctx, ref)
	if err == nil || clierr.AsError(err).Code != "not_joined" || !d.f.IOStreams.CanPrompt() {
		return to, err
	}
	yes, askErr := cmdutil.Ask(ctx, d.f.IOStreams, msg.T("ask_join"), true)
	if askErr != nil {
		return to, askErr
	}
	if !yes {
		return to, err
	}
	if err := d.join(ctx); err != nil {
		return to, err
	}
	return d.verify(ctx, ref)
}

// setup connects folders of one machine. Running it again keeps what works, repairs the rest and adds folders.
func (d *deps) setup(ctx context.Context, ref string, folders []string, opts setupOptions) (Report, error) {
	streams := d.f.IOStreams
	for _, name := range folders {
		if !validFolder(name) {
			return Report{}, clierr.UsageError("%s", msg.T("bad_folder", name))
		}
	}
	if opts.username != "" && !validAccount(opts.username) {
		return Report{}, clierr.UsageError("%s", msg.T("bad_username"))
	}
	given := ""
	if opts.passwordStdin {
		data, err := io.ReadAll(io.LimitReader(streams.In, 4096))
		if err != nil {
			return Report{}, err
		}
		given = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if given == "" || strings.ContainsAny(given, "\r\n\x00") {
			return Report{}, clierr.UsageError("%s", msg.T("bad_password_stdin"))
		}
	}
	if err := d.mount.preflight(ctx); err != nil {
		return Report{}, err
	}
	to, err := d.target(ctx, ref)
	if err != nil {
		return Report{}, err
	}
	st, err := loadState(d.statePath)
	if err != nil {
		return Report{}, err
	}
	s := &session{deps: d, opts: opts, state: st, to: to, machine: to.Machine, host: d.hostFor(to), given: given}
	if err := s.adopt(ctx); err != nil {
		return Report{}, err
	}
	if s.known && given == "" && s.healthy(ctx, folders) {
		return d.report(ctx, actionUnchanged, s.entry), nil
	}
	s.requested = folders
	if err := s.settle(ctx, folders); err != nil {
		return Report{}, err
	}
	if err := s.connect(ctx); err != nil {
		return Report{}, err
	}
	action := actionInstalled
	if s.known {
		action = actionUpdated
	}
	r := d.report(ctx, action, s.entry)
	r.Problem = s.problem
	return r, nil
}

// session is one run of setup.
type session struct {
	*deps
	opts      setupOptions
	state     *state
	to        connectview.Destination // proved to be the machine
	machine   connectview.Machine
	host      string
	given     string // --password-stdin
	entry     *entry
	known     bool     // an earlier setup exists and still applies
	password  string   // "" uses the stored one, which this account may not be able to read
	ask       bool     // the stored password failed
	moved     bool     // this computer's own address changed since the earlier setup
	replaces  *entry   // an earlier setup with another account, address or name; it goes once this one is checked
	before    []string // folders of the earlier setup
	requested []string // folders named on the command line
	problem   *Problem // what keeps a folder of the earlier setup from connecting, while the others do
	account   *account
}

// adopt starts from the earlier setup of this machine. One with another account, address or name is replaced, but only
// after the new sign-in was checked: a typo must not cost a working setup.
func (s *session) adopt(ctx context.Context) error {
	if found := s.accounts(ctx, s.machine.ID); len(found) > 0 {
		s.account = &found[0]
	}
	old := s.state.find(s.machine.ID)
	fresh := &entry{MachineID: s.machine.ID, Machine: s.machine.Name, Host: s.host, Source: s.to.Source, Method: s.mount.method(), Autostart: !s.opts.once}
	if old == nil || old.MachineID != s.machine.ID {
		s.entry = fresh
		return nil
	}
	if old.Method != s.mount.method() {
		return &clierr.Error{
			Exit: clierr.ExitConflict, Code: "smb_other_method", Message: msg.T("other_method", s.machine.Name),
			Hint: msg.T("hint_other_method", s.machine.Name),
		}
	}
	// The address stays valid when a name starts to work, so it is kept: a new host would mean new mounts.
	sameHost := old.Host == s.host || old.Host == s.machine.Address
	domain, user := splitAccount(s.opts.username)
	sameUser := s.opts.username == "" || (strings.EqualFold(user, old.User) && strings.EqualFold(domain, old.Domain))
	if sameHost && sameUser && old.Machine == s.machine.Name {
		s.entry, s.known, s.before = old, true, old.names()
		s.moved, old.Source = old.Source != s.to.Source, s.to.Source
		return nil
	}
	if sameUser {
		s.password, _ = s.mount.password(ctx, old)
		fresh.User, fresh.Domain = old.User, old.Domain
	}
	for _, name := range old.names() {
		fresh.folder(name)
	}
	s.replaces = old
	s.entry = fresh
	return nil
}

// healthy reports whether everything wanted is connected, readable and connects at login as asked.
func (s *session) healthy(ctx context.Context, folders []string) bool {
	if s.moved || s.entry.Refused || s.entry.Autostart == s.opts.once || (s.entry.Autostart && !s.mount.autostartReady(s.entry)) || len(s.entry.Folders) == 0 {
		return false
	}
	now, err := s.mount.mounted(ctx, s.entry)
	if err != nil {
		return false
	}
	for _, name := range append(s.entry.names(), folders...) {
		path, ok := now[strings.ToLower(name)]
		if !ok || s.unreadable(path) != nil {
			return false
		}
	}
	// A password changed on the server would only fail at the next login.
	if password, ok := s.mount.password(ctx, s.entry); ok {
		_, err := s.shares(ctx, s.to, login{Domain: s.entry.Domain, User: s.entry.User, Password: password})
		return !isLoginError(err)
	}
	return true
}

// unreadable is the error of reading a mounted folder. macOS may refuse this terminal the access while the folder
// itself works, which is the person's setting and no failure of the mount.
func (s *session) unreadable(path string) error {
	err := s.readable(path)
	if errors.Is(err, os.ErrPermission) && s.mount.method() == "macos" {
		return nil
	}
	return err
}

// settle fixes the account, the password and the folders, all checked against the server before anything is stored.
func (s *session) settle(ctx context.Context, folders []string) error {
	streams := s.f.IOStreams
	s.entry.Autostart = !s.opts.once
	if err := s.chooseUser(ctx); err != nil {
		return err
	}
	password := cmp.Or(s.given, s.password)
	if password == "" && s.known && !s.ask {
		stored, ok := s.mount.password(ctx, s.entry)
		if !ok && s.entry.Credential && !s.mount.readsBack() {
			// Only the system can read it: let the mount use it, and ask when that fails.
			for _, name := range folders {
				s.entry.folder(name)
			}
			if len(s.entry.Folders) > 0 {
				return nil
			}
		}
		password = stored
	}
	for attempt := 0; ; attempt++ {
		if password == "" {
			if !streams.CanPrompt() {
				return &clierr.Error{Exit: clierr.ExitUsage, Code: "password_required", Message: msg.T("password_required"), Hint: msg.T("hint_password_required", s.machine.Name)}
			}
			if attempt == 0 && s.account != nil && strings.HasPrefix(s.account.PasswordURL, "https://") {
				cmdutil.Status(streams, "%s", msg.T("password_at", s.account.PasswordURL))
			}
			typed, err := s.secret(ctx, msg.T("password_for", s.entry.account()))
			if err != nil {
				return err
			}
			if typed == "" {
				return clierr.ErrCanceled
			}
			password = typed
		}
		list, err := s.shares(ctx, s.to, login{Domain: s.entry.Domain, User: s.entry.User, Password: password})
		if err == nil {
			s.password = password
			return s.chooseFolders(ctx, list, folders)
		}
		// Three tries: servers lock accounts after more.
		if !isLoginError(err) || !streams.CanPrompt() || s.given != "" || attempt >= 2 {
			return err
		}
		cmdutil.Status(streams, "%s", err.Error())
		password = ""
	}
}

func (s *session) chooseUser(ctx context.Context) error {
	name := s.opts.username
	if name == "" && s.entry.User != "" {
		return nil
	}
	if name == "" {
		suggested := ""
		if s.account != nil {
			suggested = s.account.Username
		}
		if suggested == "" && !s.f.IOStreams.CanPrompt() {
			return &clierr.Error{Exit: clierr.ExitUsage, Code: "username_required", Message: msg.T("username_required", s.machine.Name), Hint: msg.T("hint_username_required")}
		}
		var err error
		for {
			if name, err = cmdutil.Prompt(ctx, s.f.IOStreams, msg.T("username_on", s.machine.Name), suggested); err != nil {
				return err
			}
			if validAccount(name) {
				break
			}
			cmdutil.Status(s.f.IOStreams, "%s", msg.T("bad_username"))
		}
	}
	s.entry.Domain, s.entry.User = splitAccount(name)
	return nil
}

// chooseFolders keeps the folders of the earlier setup, adds the named ones, or asks.
func (s *session) chooseFolders(ctx context.Context, list []share, folders []string) error {
	open := map[string]string{}
	var names []string
	for _, item := range list {
		if item.Open {
			open[strings.ToLower(item.Name)] = item.Name
			names = append(names, item.Name)
		}
	}
	if s.replaces != nil {
		for _, name := range s.entry.names() {
			if _, ok := open[strings.ToLower(name)]; !ok {
				s.entry.drop(name)
			}
		}
	}
	for _, name := range folders {
		actual, ok := open[strings.ToLower(name)]
		if !ok {
			return &clierr.Error{
				Exit: clierr.ExitNotFound, Code: "smb_folder_not_found", Message: msg.T("folder_not_found", name),
				Hint: msg.T("hint_folders", strings.Join(names, ", ")), Details: map[string]any{"folders": names},
			}
		}
		s.entry.folder(actual)
	}
	if len(s.entry.Folders) > 0 {
		return nil
	}
	if len(names) == 0 {
		return &clierr.Error{Exit: clierr.ExitForbidden, Code: "smb_no_folders", Message: msg.T("no_folders", s.entry.account()), Hint: msg.T("hint_no_folders")}
	}
	suggested := names
	if s.account != nil && len(s.account.Folders) > 0 {
		suggested = nil
		for _, f := range s.account.Folders {
			if actual, ok := open[strings.ToLower(f.Name)]; ok {
				suggested = append(suggested, actual)
			}
		}
	}
	chosen := suggested
	switch {
	case len(names) == 1:
		chosen = names
	case s.f.IOStreams.CanPrompt():
		var err error
		if chosen, err = s.askFolders(ctx, list, suggested); err != nil {
			return err
		}
	case s.account == nil || len(suggested) == 0:
		return &clierr.Error{
			Exit: clierr.ExitUsage, Code: "folders_required", Message: msg.T("folders_required"),
			Hint: msg.T("hint_folders_required", s.machine.Name, strings.Join(names, ", ")), Details: map[string]any{"folders": names},
		}
	}
	for _, name := range chosen {
		s.entry.folder(name)
	}
	return nil
}

func (s *session) askFolders(ctx context.Context, list []share, suggested []string) ([]string, error) {
	out := s.f.IOStreams.ErrOut
	var open []share
	for _, item := range list {
		if item.Open {
			open = append(open, item)
		}
	}
	if len(suggested) == 0 {
		for _, item := range open {
			suggested = append(suggested, item.Name)
		}
	}
	for {
		answer, err := cmdutil.Answer(ctx, s.f.IOStreams, func() {
			_, _ = fmt.Fprintln(out, msg.T("which_folders"))
			for i, item := range open {
				mark := " "
				if slices.Contains(suggested, item.Name) {
					mark = "*"
				}
				cmdutil.Status(s.f.IOStreams, "%s", strings.TrimRight(fmt.Sprintf("  %s %d) %s  %s", mark, i+1, item.Name, item.Comment), " "))
			}
			_, _ = fmt.Fprint(out, msg.T("folders_prompt"))
		})
		if err != nil {
			return nil, err
		}
		if answer == "" {
			return suggested, nil
		}
		var chosen []string
		valid := true
		for _, word := range strings.FieldsFunc(answer, func(r rune) bool { return r == ',' || r == ' ' || r == '，' || r == '、' }) {
			n, err := strconv.Atoi(word)
			if err != nil || n < 1 || n > len(open) {
				valid = false
				break
			}
			if !slices.Contains(chosen, open[n-1].Name) {
				chosen = append(chosen, open[n-1].Name)
			}
		}
		if valid && len(chosen) > 0 {
			return chosen, nil
		}
		_, _ = fmt.Fprintln(out, msg.T("folders_invalid", len(open)))
	}
}

// connect mounts the folders, reads each once and records the result. Whatever happened is saved, so uninstall can
// undo a setup that stopped half way.
func (s *session) connect(ctx context.Context) error {
	if s.replaces != nil {
		if err := s.mount.disconnect(ctx, s.replaces); err != nil {
			return err
		}
		s.state.drop(s.replaces.MachineID)
		if err := s.state.save(); err != nil {
			return err
		}
	}
	err := s.connectOnce(ctx)
	if s.password == "" && isLoginError(err) {
		// The stored password no longer works. Folders are known, so only the password is asked.
		s.ask = true
		if err := s.settle(ctx, append(s.entry.names(), s.requested...)); err != nil {
			return err
		}
		return s.connectOnce(ctx)
	}
	return err
}

func (s *session) connectOnce(ctx context.Context) error {
	// Credentials may have taken minutes to enter. Do not use a name that now points elsewhere.
	if s.entry.Host != s.to.IP && s.network.HostOf(ctx, s.machine) != s.entry.Host {
		return &clierr.Error{Exit: clierr.ExitConflict, Code: "address_changed", Message: msg.T("address_changed", s.machine.Name), Hint: msg.T("hint_rerun", s.machine.Name)}
	}
	if err := s.dropDead(ctx); err != nil {
		return err
	}
	failed, err := s.mount.connect(ctx, s.entry, s.password)
	if err == nil {
		err = s.verifyMounts(ctx, failed)
	}
	if err != nil {
		// Nothing connected: the earlier folders keep their record, the new ones never get one.
		s.forgetNew(ctx)
	} else {
		err = s.sortOut(ctx, failed)
	}
	s.entry.Refused = isLoginError(err)
	if len(s.entry.Folders) > 0 || s.entry.Credential {
		s.state.put(s.entry)
	}
	if saveErr := s.state.save(); saveErr != nil {
		return errors.Join(err, saveErr)
	}
	return errors.Join(err, s.mount.autostart(s.state.autostart()))
}

// forgetNew drops the folders of this run that are not mounted.
func (s *session) forgetNew(ctx context.Context) {
	now, err := s.mount.mounted(ctx, s.entry)
	for _, name := range s.entry.names() {
		if _, ok := now[strings.ToLower(name)]; err == nil && !ok && !slices.Contains(s.before, name) {
			s.entry.drop(name)
		}
	}
}

// sortOut decides about the folders that did not connect. A new one is an error and is not recorded. One of the
// earlier setup leaves it when the machine no longer offers it, and is reported when it only does not answer now.
func (s *session) sortOut(ctx context.Context, failed failures) error {
	good := len(failed) < len(s.entry.Folders)
	var first error
	for _, name := range s.entry.names() {
		err, bad := failed[name]
		if !bad {
			continue
		}
		wanted := !slices.Contains(s.before, name) || slices.ContainsFunc(s.requested, func(r string) bool { return strings.EqualFold(r, name) })
		if first == nil && (wanted || !good) {
			first = err
		}
		switch {
		case good && gone(err):
			s.entry.drop(name)
			if !wanted {
				cmdutil.Status(s.f.IOStreams, "%s", msg.T("folder_dropped", name))
			}
		case !wanted && s.problem == nil:
			s.problem = problemOf(err)
		}
	}
	s.forgetNew(ctx)
	return first
}

// dropDead takes off mounts of ours that no longer answer, so they are made again. The Linux root step does that itself.
func (s *session) dropDead(ctx context.Context) error {
	if !s.known || s.mount.method() == "cifs" {
		return nil
	}
	now, err := s.mount.mounted(ctx, s.entry)
	if err != nil {
		return err
	}
	dead := *s.entry
	dead.Credential, dead.Folders = false, nil
	for _, f := range s.entry.Folders {
		if path, ok := now[strings.ToLower(f.Name)]; ok && f.Ours && f.Path == path && s.unreadable(path) != nil {
			dead.Folders = append(dead.Folders, f)
		}
	}
	if len(dead.Folders) == 0 {
		return nil
	}
	return s.mount.disconnect(ctx, &dead)
}

// verifyMounts reads each connected folder once and adds the ones that fail to failed.
func (s *session) verifyMounts(ctx context.Context, failed failures) error {
	now, err := s.mount.mounted(ctx, s.entry)
	if err != nil {
		return err
	}
	good, unread := false, error(nil)
	for _, f := range s.entry.Folders {
		if _, bad := failed[f.Name]; bad {
			continue
		}
		path, ok := now[strings.ToLower(f.Name)]
		if !ok {
			failed[f.Name] = errMount(f.Name, msg.T("not_listed"), nil)
			continue
		}
		if err := s.unreadable(path); err != nil {
			unread = err
			failed[f.Name] = errMount(f.Name, err.Error(), err)
			continue
		}
		good = true
	}
	if !good && unread != nil && s.password == "" {
		return errLogin(s.entry.User, unread) // an automount shows a refused password only like this
	}
	return nil
}

// status reports every machine set up here, or only ref, and what stops a folder that is not connected.
func (d *deps) status(ctx context.Context, ref string) ([]Report, error) {
	st, err := loadState(d.statePath)
	if err != nil {
		return nil, err
	}
	reports := []Report{}
	for _, e := range st.Entries {
		if ref != "" && st.find(ref) != e {
			continue
		}
		if e.Method != d.mount.method() {
			r := Report{Action: actionStatus, Machine: e.Machine, MachineID: e.MachineID, Host: e.Host, Username: e.account(), Autostart: e.Autostart, Folders: []FolderReport{}}
			r.Problem = problemOf(&clierr.Error{Code: "smb_other_method", Message: msg.T("other_method", e.Machine), Hint: msg.T("hint_other_method", e.Machine)})
			reports = append(reports, r)
			continue
		}
		r := d.report(ctx, actionStatus, e)
		missing := slices.ContainsFunc(r.Folders, func(f FolderReport) bool { return !f.Mounted })
		to, err := d.verify(ctx, e.MachineID)
		switch {
		case err != nil:
			r.Problem = problemOf(err)
		case !d.leadsTo(e, to):
			r.Problem = problemOf(&clierr.Error{Code: "address_changed", Message: msg.T("address_changed", e.Machine), Hint: msg.T("hint_rerun", e.Machine)})
		case missing || len(r.Folders) == 0:
			r.Problem = problemOf(&clierr.Error{Code: "smb_not_mounted", Message: msg.T("not_mounted"), Hint: msg.T("hint_rerun", e.Machine)})
		case e.Autostart && !d.mount.autostartReady(e):
			r.Problem = problemOf(&clierr.Error{Code: "autostart_missing", Message: msg.T("autostart_missing"), Hint: msg.T("hint_rerun", e.Machine)})
		}
		reports = append(reports, r)
	}
	if ref != "" && len(reports) == 0 {
		reports = append(reports, Report{
			Action: actionNone, Machine: ref, Folders: []FolderReport{},
			Problem: problemOf(&clierr.Error{Code: "smb_not_set_up", Message: msg.T("not_set_up", ref), Hint: msg.T("hint_rerun", ref)}),
		})
	}
	return reports, nil
}

// leadsTo reports whether the host an entry was set up with is the verified machine now.
func (d *deps) leadsTo(e *entry, to connectview.Destination) bool {
	return e.Host == to.IP || !d.mount.byAddress() && e.Host == to.Host
}

// uninstall undoes setup for one machine. It needs neither the network nor a sign-in.
func (d *deps) uninstall(ctx context.Context, ref string) (Report, error) {
	st, err := loadState(d.statePath)
	if err != nil {
		return Report{}, err
	}
	e := st.find(ref)
	if e == nil {
		return Report{Action: actionNone, Machine: ref, Folders: []FolderReport{}}, nil
	}
	if e.Method != d.mount.method() {
		return Report{}, &clierr.Error{Exit: clierr.ExitConflict, Code: "smb_other_method", Message: msg.T("other_method", e.Machine), Hint: msg.T("hint_other_method", e.Machine)}
	}
	if err := d.mount.disconnect(ctx, e); err != nil {
		return Report{}, err
	}
	st.drop(e.MachineID)
	if err := st.save(); err != nil {
		return Report{}, err
	}
	if err := d.mount.autostart(st.autostart()); err != nil {
		return Report{}, err
	}
	return Report{Action: actionRemoved, Machine: e.Machine, MachineID: e.MachineID, Host: e.Host, Username: e.account(), Folders: []FolderReport{}}, nil
}

// loginDelays are the waits between tries of the login connection: about ten minutes in all, then it gives up. The
// network and hsulabd usually answer within the first few.
var loginDelays = []time.Duration{
	2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second,
	time.Minute, time.Minute, 2 * time.Minute, 2 * time.Minute, 3 * time.Minute,
}

// mountMissing connects the folders of every entry that wants it and is not connected, then ends. The login item runs
// it, on macOS every minute as well: a folder is lost when the Connect interface restarts, as after an update of
// hsulabd. It asks nothing, writes no log, and never repeats a password the server refused. The stored password is used only after Connect named the machine's address and
// verify reached it; until then, and when the address is no longer the one set up, it waits like for a slow network.
func (d *deps) mountMissing(ctx context.Context, sleep func(context.Context, time.Duration) error) error {
	st, err := loadState(d.statePath)
	if err != nil {
		return err
	}
	var waiting []*entry
	for _, e := range st.Entries {
		if e.Autostart && !e.Refused && e.Method == d.mount.method() && !d.allMounted(ctx, e) {
			waiting = append(waiting, e)
		}
	}
	for try := 0; len(waiting) > 0; try++ {
		waiting = slices.DeleteFunc(waiting, func(e *entry) bool {
			to, err := d.verify(ctx, e.MachineID)
			if err != nil {
				return clierr.AsError(err).Code == "machine_not_found" // removed, or no longer shared
			}
			if !d.leadsTo(e, to) {
				return false
			}
			before := slices.Clone(e.Folders)
			failed, err := d.mount.connect(ctx, e, "")
			e.Refused = isLoginError(err)
			if e.Refused || !slices.Equal(before, e.Folders) {
				_ = d.remember(e)
			}
			for _, one := range failed {
				if !gone(one) {
					return false
				}
			}
			return err == nil || e.Refused
		})
		if len(waiting) == 0 || try >= len(loginDelays) {
			return nil
		}
		if err := sleep(ctx, loginDelays[try]); err != nil {
			return err
		}
	}
	return nil
}

// allMounted reports whether every folder of e is connected now.
func (d *deps) allMounted(ctx context.Context, e *entry) bool {
	now, err := d.mount.mounted(ctx, e)
	return err == nil && !slices.ContainsFunc(e.Folders, func(f folder) bool {
		_, ok := now[strings.ToLower(f.Name)]
		return !ok
	})
}

// remember saves the mount points of e and whether its password was refused, unless setup or uninstall changed the file meanwhile.
func (d *deps) remember(e *entry) error {
	st, err := loadState(d.statePath)
	if err != nil {
		return err
	}
	current := st.find(e.MachineID)
	if current == nil || !slices.Equal(current.names(), e.names()) {
		return nil
	}
	current.Folders, current.Refused = e.Folders, e.Refused
	return st.save()
}
