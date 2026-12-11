//go:build darwin || linux

package localapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
)

// registerPortListener adds POST /v1/connect/port-listener. The answer is not JSON: on success hsulabd hijacks the
// connection, sends a 200 response with the listening socket attached as SCM_RIGHTS, and closes it.
func registerPortListener(mux *http.ServeMux, b ConnectPortBackend) {
	mux.HandleFunc("POST /v1/connect/port-listener", func(w http.ResponseWriter, r *http.Request) {
		var req ConnectPortRequest
		if !decodeBody(w, r, &req) {
			return
		}
		ln, err := b.ConnectPortListener(r.Context(), req)
		if err != nil {
			respond(w, nil, err)
			return
		}
		defer func() { _ = ln.Close() }()
		sendListener(w, ln)
	})
}

// sendListener passes the socket of ln to the peer. hsulabd keeps no descriptor of its own afterwards, so the port is
// free as soon as the peer closes the one it received.
func sendListener(w http.ResponseWriter, ln net.Listener) {
	tl, ok := ln.(*net.TCPListener)
	if !ok {
		writeProblem(w, http.StatusInternalServerError, "internal", "the listener cannot be passed")
		return
	}
	f, err := tl.File()
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	defer func() { _ = f.Close() }()
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	uc, ok := unixConnOf(conn)
	if !ok {
		return
	}
	body := []byte("{}")
	head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
	payload := append([]byte(head), body...)
	// The descriptor travels with the first byte of the response, so the peer gets both in one message.
	n, _, err := uc.WriteMsgUnix(payload, syscall.UnixRights(int(f.Fd())), nil)
	if err != nil || n != len(payload) {
		return
	}
}

// unixConnOf returns the Unix socket under an accepted connection.
func unixConnOf(c net.Conn) (*net.UnixConn, bool) {
	if pc, ok := c.(*peerConn); ok {
		c = pc.Conn
	}
	uc, ok := c.(*net.UnixConn)
	return uc, ok
}

// PostListener calls POST /v1/<path> and returns the listening socket hsulabd passed back. A refusal is a *Problem with
// hsulabd's code, as Post returns it. The caller closes the listener.
func (c *Client) PostListener(ctx context.Context, path string, body []byte) (net.Listener, error) {
	var d net.Dialer
	raw, err := d.DialContext(ctx, "unix", c.path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoDaemon, err)
	}
	defer func() { _ = raw.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	uc := raw.(*net.UnixConn)
	head := fmt.Sprintf("POST /%s/%s HTTP/1.1\r\nHost: hsulabd\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		Version, strings.TrimPrefix(path, "/"), len(body))
	if _, err := uc.Write(append([]byte(head), body...)); err != nil {
		return nil, err
	}
	data, fds, err := readWithDescriptors(uc)
	if err != nil {
		closeDescriptors(fds)
		return nil, err
	}
	res, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(data)), nil)
	if err != nil {
		closeDescriptors(fds)
		return nil, fmt.Errorf("hsulabd sent an invalid answer: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		closeDescriptors(fds)
		var p Problem
		_ = json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&p)
		if p.Code == "" {
			p.Code = "http_" + http.StatusText(res.StatusCode)
		}
		return nil, &Problem{Code: p.Code, Message: p.Message}
	}
	if len(fds) != 1 {
		closeDescriptors(fds)
		return nil, errors.New("hsulabd answered without a listening socket")
	}
	f := os.NewFile(uintptr(fds[0]), "hsulabd-listener")
	defer func() { _ = f.Close() }()
	return net.FileListener(f)
}

// readWithDescriptors reads a connection to its end and returns the bytes and every descriptor passed with them.
func readWithDescriptors(uc *net.UnixConn) ([]byte, []int, error) {
	var data []byte
	var fds []int
	buf := make([]byte, 4096)
	oob := make([]byte, syscall.CmsgSpace(8*4))
	for {
		n, oobn, _, _, err := uc.ReadMsgUnix(buf, oob)
		data = append(data, buf[:n]...)
		if oobn > 0 {
			msgs, perr := syscall.ParseSocketControlMessage(oob[:oobn])
			if perr != nil {
				return nil, fds, perr
			}
			for _, m := range msgs {
				got, rerr := syscall.ParseUnixRights(&m)
				if rerr != nil {
					continue
				}
				for _, fd := range got {
					syscall.CloseOnExec(fd)
					fds = append(fds, fd)
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return data, fds, nil
		}
		if err != nil {
			return nil, fds, err
		}
	}
}

func closeDescriptors(fds []int) {
	for _, fd := range fds {
		_ = syscall.Close(fd)
	}
}
