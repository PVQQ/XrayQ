//go:build linux

package nodestate

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"xrayq/api"
)

func TestXboardPrivateState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	node := api.ClientInfo{APIHost: "https://panel.invalid", NodeType: "Vless", NodeID: 3, Key: "fixture-private-token"}
	open := func(purpose string) *Store {
		t.Helper()
		s, err := Open(dir, purpose, node)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open("test")
	var got string
	if s.Load(&got) != ErrMissing {
		t.Fatal("expected empty directory")
	}
	if other, err := Open(dir, "test", node); err == nil {
		other.Close()
		t.Fatal("unlocked duplicate")
	}
	const secret = "synthetic-private-material"
	if s.Save(secret) != nil || s.Load(&got) != nil || got != secret {
		t.Fatal("round trip failed")
	}
	raw, err := os.ReadFile(filepath.Join(dir, s.name))
	if err != nil || bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte(node.Key)) {
		t.Fatal("unprotected state")
	}
	s.Close()
	s = open("test")
	if s.Load(&got) != nil {
		t.Fatal("cannot reopen")
	}
	s.Close()
	node.Key = "changed"
	s = open("test")
	if s.Load(&got) != ErrInvalid {
		t.Fatal("accepted wrong token")
	}
	s.Close()
	node.Key = "fixture-private-token"
	s = open("test")
	defer s.Close()
	raw[len(raw)-1] ^= 1
	if os.WriteFile(filepath.Join(dir, s.name), raw, 0600) != nil || s.Load(&got) != ErrInvalid {
		t.Fatal("tampering accepted")
	}
	if s.Clear() != nil || s.Load(&got) != ErrMissing {
		t.Fatal("clear failed")
	}
	if os.Chmod(dir, 0755) != nil {
		t.Fatal("chmod")
	}
	if _, err := Open(dir, "other", node); err == nil {
		t.Fatal("accepted shared directory")
	}
}
