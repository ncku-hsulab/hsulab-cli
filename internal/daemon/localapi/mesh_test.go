//go:build connect2

package localapi

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMeshDialOwnerAndScope(t *testing.T) {
	cfg := MeshDialConfig{OwnerUID: 501, OwnerSID: "S-1-5-21-10", DialContext: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("refused call reached dialer")
		return nil, nil
	}}
	for _, tc := range []struct {
		peer             Peer
		windows, allowed bool
	}{
		{Peer{UID: 501}, false, true},
		{Peer{Administrator: true}, false, true},
		{Peer{UID: 502}, false, false},
		{Peer{}, false, false},
		{Peer{SID: cfg.OwnerSID}, true, true},
		{Peer{SID: "S-1-5-18"}, true, true},
		{Peer{}, true, false},
		{Peer{SID: "S-1-5-21-11", Administrator: true}, true, false},
	} {
		if cfg.permits(tc.peer, tc.windows) != tc.allowed {
			t.Fatal("unexpected peer decision")
		}
	}
	for _, host := range []string{"gpu1", "GPU1.HSULAB.INTERNAL.", "gpu1.hsulab.internal"} {
		if got, ok := MeshHost(host); !ok || got != "gpu1.hsulab.internal" {
			t.Errorf("rejected %s", host)
		}
	}
	for _, host := range []string{"", "127.0.0.1", "10.77.0.4", "::1", "https://x", "gpu1:22", "svc.gpu1.hsulab.internal", "gpu1.example.org", "gpu1.hsulab.internal.example", "gpu1\n", "user@host", "K"} {
		if _, ok := MeshHost(host); ok {
			t.Errorf("accepted %s", host)
		}
	}
	h := handlerWithMesh(&fakeBackend{}, []MeshDialConfig{cfg})
	p := Peer{UID: cfg.OwnerUID}
	if runtime.GOOS == "windows" {
		p = Peer{SID: cfg.OwnerSID}
	}
	owner := WithPeer(t.Context(), p)
	check := func(ctx context.Context, body string, want int) {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, meshDialPath, strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("status %d want %d", w.Code, want)
		}
	}
	check(t.Context(), `{"host":"gpu1","port":80}`, 403)
	check(t.Context(), `{"host":"gpu1","port":22}`, 403)
	for _, body := range []string{`{"host":"example.org","port":80}`, `{"host":"gpu1","port":0}`, `{"host":"gpu1","port":65536}`, `{"host":"gpu1","port":-1}`, `{"host":"gpu1","port":80,"address":"other"}`, `{"host":"gpu1","port":80}{}`} {
		check(owner, body, 400)
	}
}

func TestMeshDialTunnel(t *testing.T) {
	ln, endpoint := testListener(t)
	cfg := MeshDialConfig{OwnerUID: 501, OwnerSID: "S-1-5-21-10", DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "gpu1.hsulab.internal:5432" {
			return nil, net.ErrClosed
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = server.Write([]byte("hi"))
			_, _ = io.CopyN(server, server, 4)
		}()
		return client, nil
	}}
	srv := &http.Server{Handler: handlerWithMesh(&fakeBackend{}, []MeshDialConfig{cfg}), ReadHeaderTimeout: time.Second, ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
		p := Peer{UID: cfg.OwnerUID}
		if runtime.GOOS == "windows" {
			p = Peer{SID: cfg.OwnerSID}
		}
		return WithPeer(ctx, p)
	}}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	conn, reader, err := DialMesh(ctx, endpoint, "gpu1", 5432)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = conn.Write([]byte{0, 1, 2, 255}); err != nil {
		t.Fatal(err)
	}
	var got [6]byte
	if _, err = io.ReadFull(reader, got[:]); err != nil || string(got[:]) != "hi\x00\x01\x02\xff" {
		t.Fatalf("raw stream lost bytes: %v", err)
	}
}
