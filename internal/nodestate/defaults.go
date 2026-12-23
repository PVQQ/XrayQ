package nodestate

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

// DefaultDir creates a purpose-specific directory only under the service's
// state home. Explicit administrator-supplied paths still go through Open.
func DefaultDir(purpose string) (string, error) {
	if runtime.GOOS != "linux" || (purpose != "offline" && purpose != "traffic") {
		return "", ErrInvalid
	}
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		if os.Geteuid() == 0 {
			base = "/var/lib"
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", errors.New("no service home, configure an absolute state directory")
			}
			base = filepath.Join(home, ".local", "state")
		}
	}
	if !filepath.IsAbs(base) {
		return "", errors.New("XDG_STATE_HOME must be absolute")
	}
	// Never chmod an existing directory or follow an xrayq symlink. Reject
	// writable shared parents before creating any children in them.
	for _, path := range []string{base, filepath.Join(base, "xrayq"), filepath.Join(base, "xrayq", purpose)} {
		if err := os.MkdirAll(path, 0700); err != nil {
			return "", err
		}
		fi, err := os.Lstat(path)
		if err != nil || !fi.IsDir() || !owned(fi) || fi.Mode().Perm()&0022 != 0 {
			return "", errors.New("unsafe service state directory: " + path)
		}
	}
	return filepath.Join(base, "xrayq", purpose), nil
}
