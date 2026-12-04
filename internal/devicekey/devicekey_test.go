package devicekey

import (
	"os"
	"path/filepath"
	"testing"
)

// The automation account never uses the OS keychain: its device key is a file in the settings directory even
// without HSULAB_CREDENTIAL_STORE=file.
func TestAutomationEnvKeepsTheDeviceKeyInAFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HSULAB_CONFIG_DIR", dir)
	t.Setenv("HSULAB_CREDENTIAL_STORE", "")
	t.Setenv("HSULAB_AUTOMATION_KEY", filepath.Join(dir, "key.pem"))
	t.Setenv("HSULAB_AUTOMATION_USER", "robot")
	if useKeychain() {
		t.Fatal("the automation account must not use the keychain")
	}
	key, err := Load("https://portal.hsulab.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "device-key.json")); err != nil {
		t.Fatalf("the device key file was not written: %v", err)
	}
	again, err := Load("https://portal.hsulab.test")
	if err != nil {
		t.Fatal(err)
	}
	if again.KeyID() != key.KeyID() {
		t.Fatal("the stored key was not read back")
	}
}
