package automationcmd

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/automation"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdtest"
)

func TestKeygenWritesAPrivateKeyAndPrintsItsIDs(t *testing.T) {
	env := cmdtest.New(t, http.NotFoundHandler(), nil)
	path := filepath.Join(t.TempDir(), "robot.pem")
	if err := env.Run(NewCmd, "keygen", "--out", path); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	var view keyView
	if err := json.Unmarshal(env.Out.Bytes(), &view); err != nil {
		t.Fatalf("%v: %s", err, env.Out)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	key, err := (&automation.Account{KeyPath: path}).Key()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if view.PublicKey != automation.PublicKey(pub) || view.KeyID != automation.KeyID(pub) {
		t.Fatalf("printed %+v for key %x", view, pub)
	}
	if len(view.PublicKey) != 43 || len(view.KeyID) != len("sha256:")+64 {
		t.Fatalf("printed %+v", view)
	}

	// An existing key is never replaced.
	before, _ := os.ReadFile(path)
	err2 := env.Run(NewCmd, "keygen", "--out", path)
	if err2 == nil || err2.Code != "key_exists" || err2.Exit != clierr.ExitConflict {
		t.Fatalf("second keygen: %v", err2)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("the existing key was overwritten")
	}
}

func TestKeygenIsHidden(t *testing.T) {
	if !NewCmd(nil).Hidden {
		t.Fatal("automation must stay out of help and the command reference")
	}
}
