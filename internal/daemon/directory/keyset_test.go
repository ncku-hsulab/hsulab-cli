package directory

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

// PROTOCOL.md 12.35, rule 2: a member key never signs a proof, and a stream key never signs a link.
func TestMemberKeysAreApartFromStreamKeys(t *testing.T) {
	stream, member := newPortalKey(t), newPortalKey(t)
	path := filepath.Join(t.TempDir(), "keys.json")
	ks, err := OpenKeySet(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{stream.jwk}, MemberKeys: []JWK{member.jwk}}); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenKeySet(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []*KeySet{ks, reopened} {
		if key, ok := k.MemberKey(member.jwk.KID); !ok || !key.Equal(member.pub) {
			t.Fatal("the member key is not trusted")
		}
		if _, ok := k.MemberKey(stream.jwk.KID); ok {
			t.Fatal("a stream key counts as a member key")
		}
		if _, err := k.Verify(stream.sign(t, snapshotBody(t, stream.jwk.KID, 1, "ACTIVE"))); err != nil {
			t.Fatal(err)
		}
		if _, err := k.Verify(member.sign(t, snapshotBody(t, member.jwk.KID, 1, "ACTIVE"))); !errors.Is(err, ErrUntrustedKey) {
			t.Fatal("a member key signed a directory", err)
		}
	}

	// A refused set changes nothing.
	bad := member.jwk
	bad.KID = stream.jwk.KID
	for name, set := range map[string]PortalKeys{
		"key in both lists": {Keys: []JWK{stream.jwk, member.jwk}, MemberKeys: []JWK{member.jwk}},
		"malformed member":  {Keys: []JWK{stream.jwk}, MemberKeys: []JWK{bad}},
		"no stream key":     {MemberKeys: []JWK{member.jwk}},
	} {
		if ks.AcceptOrigin(set) == nil {
			t.Fatal("accepted", name)
		}
	}
	if _, ok := ks.MemberKey(member.jwk.KID); !ok {
		t.Fatal("a refused set changed the trusted one")
	}

	// An older Portal lists no member keys.
	if err := ks.AcceptOrigin(PortalKeys{Keys: []JWK{stream.jwk}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := ks.MemberKey(member.jwk.KID); ok {
		t.Fatal("a member key that Portal no longer lists is trusted")
	}
}

func TestMissingMemberKeySignalsOnce(t *testing.T) {
	member := newPortalKey(t)
	var ks KeySet
	for range 3 {
		if _, ok := ks.MemberKey(member.jwk.KID); ok {
			t.Fatal("an empty set trusts a key")
		}
	}
	signals := 0
	for {
		select {
		case <-ks.MemberKeyMissing():
			signals++
			continue
		default:
		}
		break
	}
	if signals != 1 {
		t.Fatalf("%d signals", signals)
	}
}

func TestFetchPortalKeysReadsMemberKeys(t *testing.T) {
	stream, member := newPortalKey(t), newPortalKey(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []JWK{stream.jwk}, "memberKeys": []JWK{member.jwk}})
	}))
	defer srv.Close()
	set, err := FetchPortalKeys(t.Context(), srv.Client(), srv.URL)
	if err != nil || len(set.MemberKeys) != 1 || set.MemberKeys[0] != member.jwk {
		t.Fatalf("%+v %v", set, err)
	}
}
