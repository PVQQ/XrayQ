//go:build !linux

package nodestate

import "os"

func owned(os.FileInfo) bool { return false }

func lockFile(*os.Root, string) (*os.File, error) { return nil, ErrInvalid }
