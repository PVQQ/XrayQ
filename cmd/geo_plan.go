package cmd

import (
	"fmt"

	"xrayq/panel"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use: "geo-plan", Short: "Print validated timer and download settings for the Linux manager", Args: cobra.NoArgs, SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var cfg panel.Config
			if err := readLocalConfig(cfgFile, &cfg); err != nil {
				return err
			}
			plan, err := cfg.GeoUpdate.Plan()
			if err != nil {
				return err
			}
			// Keep the five-line protocol and URLs for explicit manual updates.
			// A disabled schedule must never be mistaken for a valid calendar.
			if !plan.Enabled {
				plan.Calendar = "disabled"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s\n%s\n%s\n%s\n%s\n", plan.Calendar, plan.GeoIP, plan.GeoSite, plan.GeoIPSum, plan.GeoSiteSum)
			return err
		},
	})
}
