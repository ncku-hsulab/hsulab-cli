// Package connectview is what one person can use on HsuLab Connect: the machines they reach, the services on them,
// and how each kind of service is opened. `hsulab connect service list`, `connect open` and `connect smb` share it.
package connectview

import (
	"net"
	"net/url"
	"strconv"

	"github.com/ncku-hsulab/hsulab-cli/internal/i18n"
)

// Suffix is the DNS suffix of every Connect machine. The Mesh DNS answers <machine>.hsulab.internal only, never a
// name below it.
const Suffix = "hsulab.internal"

// How a service is opened on this computer.
const (
	OpenSSH     = "ssh"     // an ssh session
	OpenFolder  = "folder"  // mounted as a folder
	OpenBrowser = "browser" // the web browser
	OpenApp     = "app"     // the application the system registered for the URL
	OpenCopy    = "copy"    // nothing to start: the address is the answer
)

// Type is one kind of service. Portal shows the same table.
type Type struct {
	Key    string
	Label  i18n.Text
	Port   int
	How    string
	Scheme string // of the URL that names it; empty when the address says it all
}

// Types is the table: the kind of a service follows from its protocol and port. "web" also covers every service
// declared as HTTP, and "other" everything not listed.
var Types = []Type{
	{Key: "ssh", Label: i18n.Text{En: "SSH", Zh: "SSH"}, Port: 22, How: OpenSSH},
	{Key: "smb", Label: i18n.Text{En: "SMB files", Zh: "SMB 檔案分享"}, Port: 445, How: OpenFolder, Scheme: "smb"},
	{Key: "web", Label: i18n.Text{En: "Web", Zh: "網頁"}, Port: 80, How: OpenBrowser, Scheme: "http"},
	{Key: "rdp", Label: i18n.Text{En: "Remote Desktop", Zh: "遠端桌面"}, Port: 3389, How: OpenApp, Scheme: "rdp"},
	{Key: "vnc", Label: i18n.Text{En: "VNC", Zh: "VNC"}, Port: 5900, How: OpenApp, Scheme: "vnc"},
	{Key: "postgres", Label: i18n.Text{En: "PostgreSQL", Zh: "PostgreSQL"}, Port: 5432, How: OpenCopy},
	{Key: "mysql", Label: i18n.Text{En: "MySQL", Zh: "MySQL"}, Port: 3306, How: OpenCopy},
	{Key: "rtmp", Label: i18n.Text{En: "RTMP", Zh: "RTMP"}, Port: 1935, How: OpenCopy, Scheme: "rtmp"},
	{Key: "rtsp", Label: i18n.Text{En: "RTSP", Zh: "RTSP"}, Port: 554, How: OpenCopy, Scheme: "rtsp"},
	{Key: "other", Label: i18n.Text{En: "Other", Zh: "其他"}, How: OpenCopy},
}

// TypeByKey finds a type by its key.
func TypeByKey(key string) (Type, bool) {
	for _, t := range Types {
		if t.Key == key {
			return t, true
		}
	}
	return Type{}, false
}

// TypeOf is the kind of the service at protocol (TCP, HTTP or UDP) and port.
func TypeOf(protocol string, port int) Type {
	key := "other"
	switch {
	case protocol == "HTTP", protocol == "TCP" && port == 443:
		key = "web"
	case protocol == "TCP":
		for _, t := range Types {
			if t.Port == port && port != 0 {
				key = t.Key
			}
		}
	}
	t, _ := TypeByKey(key)
	return t
}

// Link is the URL or command that opens the service of type t at host and port, "" when only the address helps.
// goos decides how Remote Desktop is named: only Windows has a command for it.
func Link(t Type, goos, machine, host, account string, port int) string {
	switch t.Key {
	case "ssh":
		if account != "" {
			host = account + "@" + host
		}
		return "ssh " + host
	case "smb":
		return "hsulab connect smb setup " + machine
	case "rdp":
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		switch goos {
		case "windows":
			return "mstsc /v:" + addr
		case "darwin": // the form Microsoft's client for Mac registers
			return "rdp://full%20address=s:" + addr
		}
		return "rdp://" + addr
	}
	if t.Scheme == "" {
		return ""
	}
	u := url.URL{Scheme: t.Scheme, Host: host}
	if t.Key == "web" && port == 443 {
		u.Scheme = "https"
	} else if port != t.Port {
		u.Host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return u.String()
}
