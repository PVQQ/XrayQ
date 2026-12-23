//go:build !linux

package cmd

func listenGeo(_ string, _ func(func() error) error) func() { return func() {} }
