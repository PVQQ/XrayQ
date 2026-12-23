package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/xtls/xray-core/core"
)

var (
	version  = "1.1.0-multi.1"
	codename = "XrayQ"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print current version of XrayQ",
		Run: func(cmd *cobra.Command, args []string) {
			showVersion()
		},
	})
}

func showVersion() {
	fmt.Printf("%s %s Xray-core %s\n", codename, version, core.Version())
}
