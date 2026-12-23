package cmd

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"xrayq/api"
	"xrayq/api/newV2board"
	"xrayq/panel"
)

func init() { rootCmd.AddCommand(trafficCommand()) }

func trafficCommand() *cobra.Command {
	var dir, accept, retry string
	var index int
	var details, stdin bool
	cmd := &cobra.Command{
		Use: "traffic", Short: "Inspect or reconcile local Xboard traffic while the node is stopped",
		Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if dir == "" {
				dir = os.Getenv("XRAYQ_TRAFFIC_DIR")
			}
			file := cfgFile
			if file == "" {
				file = "config.yml"
			}
			v := viper.New()
			v.SetConfigFile(file)
			var cfg panel.Config
			if v.ReadInConfig() != nil || v.UnmarshalExact(&cfg, decodeFallbackLimit) != nil {
				return errors.New("cannot read traffic configuration")
			}
			if index < 0 || index >= len(cfg.NodesConfig) {
				return errors.New("invalid Nodes index")
			}
			n := cfg.NodesConfig[index]
			if n == nil || n.PanelType != "Xboard" || n.ApiConfig == nil {
				return errors.New("select a configured Xboard node")
			}
			a := n.ApiConfig
			if stdin {
				data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 4097))
				if err != nil || len(data) > 4096 {
					return errors.New("cannot read panel key")
				}
				a.Key = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
			}
			j, err := newV2board.OpenJournal(dir, api.ClientInfo{APIHost: a.APIHost, NodeType: a.NodeType, NodeID: a.NodeID, Key: a.Key})
			if err != nil {
				return err
			}
			defer j.Close()
			if cmd.Flags().Changed("accept-id") || cmd.Flags().Changed("retry-id") {
				id := accept
				if cmd.Flags().Changed("retry-id") {
					id = retry
				}
				if err = j.Resolve(id, retry != ""); err != nil {
					return err
				}
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(j.Report(details))
		},
	}
	f := cmd.Flags()
	f.StringVar(&dir, "dir", "", "Absolute journal directory (defaults to XRAYQ_TRAFFIC_DIR or the service state directory)")
	f.IntVar(&index, "index", 0, "Zero-based Nodes index in the configuration")
	f.BoolVar(&details, "details", false, "Include private user IDs and byte counts")
	f.BoolVar(&stdin, "key-stdin", false, "Read the original panel key from stdin")
	f.StringVar(&accept, "accept-id", "", "Remove a batch confirmed as counted by Xboard")
	f.StringVar(&retry, "retry-id", "", "Requeue a batch confirmed as uncounted by Xboard")
	cmd.MarkFlagsMutuallyExclusive("accept-id", "retry-id")
	return cmd
}
