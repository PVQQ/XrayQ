// Package nodestate stores private, authenticated snapshots for one Xboard node.
// The service owns the directory. No untrusted process should be able to write it.
package nodestate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"xrayq/api"
)

const maxSize = 64 << 20

var (
	ErrMissing = errors.New("no saved node state")
	ErrInvalid = errors.New("node state unavailable or invalid")
)

type Store struct {
	dir  *os.Root
	lock *os.File
	name string
	aead cipher.AEAD
}

func Open(path, purpose string, node api.ClientInfo) (*Store, error) {
	if !filepath.IsAbs(path) || node.NodeID <= 0 || node.APIHost == "" || node.Key == "" || node.Key == "CHANGE_ME" {
		return nil, ErrInvalid
	}
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !owned(info) {
		return nil, errors.New("node state requires a private 0700 directory owned by the service on Linux")
	}
	// Separate both filenames and AEAD keys by purpose and node identity. Rotating
	// the panel credential invalidates old state without storing it on disk.
	identity, _ := json.Marshal([]any{"xrayq-state-v1", purpose, node.APIHost, node.NodeID, node.NodeType})
	hash := sha256.Sum256(identity)
	name := hex.EncodeToString(hash[:]) + ".state"
	key, err := hkdf.Key(sha256.New, []byte(node.Key), nil, string(identity), 32)
	if err != nil {
		return nil, ErrInvalid
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalid
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, ErrInvalid
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrInvalid
	}
	lock, err := lockFile(root, name+".lock")
	if err != nil {
		root.Close()
		return nil, errors.New("cannot lock node state, check permissions and duplicate node processes")
	}
	return &Store{dir: root, lock: lock, name: name, aead: aead}, nil
}

func (s *Store) Close() {
	s.lock.Close()
	s.dir.Close()
}

func (s *Store) Load(dst any) error {
	fi, err := s.dir.Lstat(s.name)
	if errors.Is(err, os.ErrNotExist) {
		return ErrMissing
	}
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || !owned(fi) || fi.Size() > maxSize {
		return ErrInvalid
	}
	f, err := s.dir.Open(s.name)
	if err != nil {
		return ErrInvalid
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(data) > maxSize {
		return ErrInvalid
	}
	plain, err := s.aead.Open(nil, nil, data, []byte(s.name))
	if err != nil || json.Unmarshal(plain, dst) != nil {
		return ErrInvalid
	}
	return nil
}

func (s *Store) Save(value any) error {
	data, err := json.Marshal(value)
	if err != nil || len(data)+s.aead.Overhead() > maxSize {
		return ErrInvalid
	}
	sealed := s.aead.Seal(nil, nil, data, []byte(s.name))
	tmp := s.name + "." + rand.Text()
	f, err := s.dir.OpenFile(tmp, os.O_EXCL|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return ErrInvalid
	}
	defer s.dir.Remove(tmp)
	_, err = f.Write(sealed)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil || closeErr != nil || s.dir.Rename(tmp, s.name) != nil {
		return ErrInvalid
	}
	return s.syncDir()
}

func (s *Store) Clear() error {
	if err := s.dir.Remove(s.name); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return ErrInvalid
	}
	return s.syncDir()
}

func (s *Store) syncDir() error {
	d, err := s.dir.Open(".")
	if err != nil {
		return ErrInvalid
	}
	defer d.Close()
	if d.Sync() != nil {
		return ErrInvalid
	}
	return nil
}
