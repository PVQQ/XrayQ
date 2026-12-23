package cmd

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"

	log "github.com/sirupsen/logrus"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"xrayq/panel"
)

var (
	cfgFile string
	rootCmd = &cobra.Command{
		Use: "xrayq",
		Run: func(cmd *cobra.Command, args []string) {
			if err := run(); err != nil {
				log.Fatal(err)
			}
		},
	}
)

func init() {
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "Config file for XrayQ.")
}

func getConfig() *viper.Viper {
	config := viper.New()

	// Set custom path and name
	if cfgFile != "" {
		config.SetConfigFile(cfgFile)
		configPath := filepath.Dir(cfgFile)
		// Set ASSET Path and Config Path for XrayQ
		os.Setenv("XRAY_LOCATION_ASSET", configPath)
		os.Setenv("XRAY_LOCATION_CONFIG", configPath)
	} else {
		// Set default config path
		config.SetConfigName("config")
		config.SetConfigType("yml")
		config.AddConfigPath(".")
	}

	if err := config.ReadInConfig(); err != nil {
		log.Panic("Cannot read or parse configuration file")
	}

	return config
}

func run() error {
	showVersion()

	config := getConfig()
	panelConfig := &panel.Config{}
	if err := config.Unmarshal(panelConfig, decodeFallbackLimit); err != nil {
		return errors.New("invalid configuration fields or types")
	}

	if err := loadMulti(config.ConfigFileUsed(), panelConfig); err != nil {
		return err
	}
	if _, err := panelConfig.GeoUpdate.Plan(); err != nil {
		return err
	}
	if panelConfig.LogConfig != nil && panelConfig.LogConfig.Level == "debug" {
		log.SetReportCaller(true)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Subscribe before starting the panel, which may block on remote requests.
	file := filepath.Clean(config.ConfigFileUsed())
	w, err := newConfigWatcher(file)
	if err != nil {
		log.Warn("Configuration watcher unavailable, restart to apply changes")
	} else {
		defer w.Close()
	}

	p := panel.New(panelConfig)
	p.Start()
	defer func() {
		if p.Running {
			p.Close()
		}
	}()
	runtime.GC()
	var lifecycle sync.Mutex
	stopGeo := listenGeo(file, func(verify func() error) error {
		lifecycle.Lock()
		defer lifecycle.Unlock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return p.ReloadGeo(verify)
	})
	defer stopGeo()
	if w == nil {
		<-ctx.Done()
		return nil
	}

	// Reload and shutdown run on the same goroutine. The deferred close
	// always targets the last instance, never one already replaced.
	var reloadErr error
	runWatcher(ctx, file, w, func(next *panel.Config) {
		lifecycle.Lock()
		defer lifecycle.Unlock()
		if onlyGeoChanged(*panelConfig, *next) {
			panelConfig.GeoUpdate = next.GeoUpdate
			log.Info("Geo settings updated without restarting nodes")
			return
		}
		log.Info("Local configuration checked, restarting panel")
		replacement, applied := replacePanel(p, panelConfig, next)
		if replacement == nil {
			reloadErr = errors.New("reload and previous configuration restart both failed")
			stop()
			return
		}
		p = replacement
		if applied {
			panelConfig = next
		}
		runtime.GC()
	})
	if ctx.Err() == nil {
		log.Warn("Configuration watcher stopped, restart to apply changes")
		<-ctx.Done()
	}
	return reloadErr
}

func Execute() error {
	return rootCmd.Execute()
}
