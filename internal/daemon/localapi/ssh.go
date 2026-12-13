package localapi

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
)

// SSHProxyRequest is the body of POST /v1/ssh/proxy. The response is not JSON: after the request
// the connection carries raw bytes in both directions, the SSH protocol to the machine's sshd.
type SSHProxyRequest struct {
	Machine string `json:"machine"`
	// Account is the login the tunnel is bound to (PROTOCOL.md 12.28).
	Account string `json:"account"`
}

// proxyStatus is the status line written before the raw stream starts.
const proxyStatus = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"

// serveSSHProxy opens the tunnel, then takes over the connection: after the 200 header, every byte
// the client sends goes to the machine and every byte the machine sends goes back. Failures are
// answered as ordinary Problem responses before the takeover.
func serveSSHProxy(w http.ResponseWriter, r *http.Request, b ConnectBackend) {
	var req SSHProxyRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.Machine == "" || req.Account == "" {
		writeProblem(w, http.StatusBadRequest, "bad_request", "machine and account are required")
		return
	}
	stream, err := b.ConnectSSH(r.Context(), req.Machine, req.Account)
	if err != nil {
		code, msg := "tunnel_failed", "the SSH tunnel could not be opened"
		if c, ok := err.(interface{ Code() string }); ok {
			code = c.Code()
		}
		writeProblem(w, http.StatusBadGateway, code, msg)
		return
	}
	serveTunnel(w, stream)
}

// serveTunnel preserves bytes buffered past the HTTP request during takeover.
func serveTunnel(w http.ResponseWriter, stream io.ReadWriteCloser) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = stream.Close()
		writeProblem(w, http.StatusInternalServerError, "internal", "the connection cannot be taken over")
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		_ = stream.Close()
		return
	}
	if _, err := rw.WriteString(proxyStatus); err != nil || rw.Flush() != nil {
		_ = stream.Close()
		_ = conn.Close()
		return
	}
	Splice(conn, rw.Reader, stream)
}

// Splice copies bytes both ways between the client connection (read through rd, which may hold
// bytes the server already buffered) and stream. A half-close from one side is passed on, and both
// ends close when both directions finish.
func Splice(client net.Conn, rd *bufio.Reader, stream io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(stream, rd)
		closeWrite(stream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, stream)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = stream.Close()
	_ = client.Close()
}

// closeWrite half-closes a connection when it supports that; otherwise nothing is sent.
func closeWrite(v any) {
	if cw, ok := v.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// DialSSHProxy asks the daemon listening at endpoint for an SSH tunnel to machine, bound to account. On success it
// returns the connection (raw bytes to and from the machine's sshd) and the reader that holds any
// bytes already received. A refusal is returned as a *Problem. A dial error means no daemon runs.
func DialSSHProxy(ctx context.Context, endpoint, machine, account string) (net.Conn, *bufio.Reader, error) {
	return dialTunnel(ctx, endpoint, "/v1/ssh/proxy", SSHProxyRequest{Machine: machine, Account: account})
}

func dialTunnel(ctx context.Context, endpoint, path string, request any) (net.Conn, *bufio.Reader, error) {
	conn, err := dialer(endpoint)(ctx, "", "")
	if err != nil {
		return nil, nil, err
	}
	// A local daemon can disappear during the HTTP handshake. A cancellation
	// closes the socket until the caller takes ownership of the raw stream.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	body, err := json.Marshal(request)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	head := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: hsulabd\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", path, len(body))
	if _, err := conn.Write(append([]byte(head), body...)); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil) //nolint:bodyclose // on success the body is the tunnel; the connection goes to the caller
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var p Problem
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&p)
		_ = conn.Close()
		if p.Code == "" {
			p.Code = "daemon_error"
		}
		return nil, nil, &p
	}
	if !stop() || ctx.Err() != nil {
		_ = conn.Close()
		return nil, nil, ctx.Err()
	}
	return conn, br, nil
}
