//go:build linux

package nodestate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestXboardStateDefaults(t *testing.T) {
	base := filepath.Join(t.TempDir(), "state")
	t.Setenv("XDG_STATE_HOME", base)
	for _, name := range []string{"offline", "traffic", "offline"} {
		path, err := DefaultDir(name)
		if err != nil || path != filepath.Join(base, "xrayq", name) {
			t.Fatal(path, err)
		}
		if fi, err := os.Lstat(path); err != nil || fi.Mode().Perm() != 0700 {
			t.Fatal("state directory must be private")
		}
	}
	t.Setenv("XDG_STATE_HOME", "relative")
	if _, err := DefaultDir("offline"); err == nil {
		t.Fatal("accepted relative state home")
	}
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	if err := os.Symlink(base, filepath.Join(dir, "xrayq")); err != nil {
		t.Fatal(err)
	}
	if _, err := DefaultDir("traffic"); err == nil {
		t.Fatal("accepted linked application directory")
	}
	if err := os.Chmod(base, 0770); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", base)
	if _, err := DefaultDir("offline"); err == nil {
		t.Fatal("accepted group writable state home")
	}
}
