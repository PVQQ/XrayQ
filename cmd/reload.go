package cmd

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"time"

	"github.com/fsnotify/fsnotify"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/viper"
	"xrayq/panel"
)

// Keep the panel's live configuration and process-wide asset paths untouched.
// Viper can keep old values after a failed read, so never reuse its snapshot.
func reloadCandidate(file string) (next *panel.Config, err error) {
	defer func() {
		if recover() != nil {
			next, err = nil, errors.New("configuration rejected by core")
		}
	}()
	v := viper.New()
	v.SetConfigFile(file)
	if v.ReadInConfig() != nil {
		return nil, errors.New("cannot read or parse configuration file")
	}
	var cfg panel.Config
	if v.UnmarshalExact(&cfg, decodeFallbackLimit) != nil {
		return nil, errors.New("invalid configuration fields or types")
	}
	if loadMulti(file, &cfg) != nil || validateLocalConfig(&cfg) != nil {
		// Validation errors may include file paths. Keep them out of daemon logs.
		return nil, errors.New("local validation failed, run xrayq check for details")
	}
	return &cfg, nil
}

func newConfigWatcher(file string) (*fsnotify.Watcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	if err := w.Add(filepath.Dir(file)); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

// Watch the directory to keep receiving events across atomic replacement and
// deletion/recreation. Wait for the last write instead of dropping rapid saves.
func runWatcher(ctx context.Context, file string, w *fsnotify.Watcher, apply func(*panel.Config)) {
	target, _ := filepath.EvalSymlinks(file)
	var timer *time.Timer
	var pending <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-w.Events:
			if !ok {
				return
			}
			if !event.Has(fsnotify.Create | fsnotify.Write | fsnotify.Rename | fsnotify.Remove) {
				continue
			}
			changed := filepath.Clean(event.Name) == file || filepath.Clean(event.Name) == filepath.Join(filepath.Dir(file), multiFile)
			// A projected volume can replace a symlink above the target.
			if changed || target != file {
				current, _ := filepath.EvalSymlinks(file)
				changed = changed || (current != "" && current != target)
				target = current
			}
			if !changed {
				continue
			}
			const quiet = 400 * time.Millisecond
			if timer == nil {
				timer = time.NewTimer(quiet)
			} else {
				timer.Reset(quiet)
			}
			pending = timer.C
		case _, ok := <-w.Errors:
			if !ok {
				return
			}
			log.Warn("Configuration watcher error, verify saved changes")
		case <-pending:
			pending = nil
			next, err := reloadCandidate(file)
			if err != nil {
				log.WithError(err).Warn("Reload rejected, keeping the running panel")
				continue
			}
			if ctx.Err() == nil {
				apply(next)
			}
		}
	}
}

// Keep the established connections when the administrator only edits GeoUpdate.
// A save with otherwise identical YAML can still request a JSON config reload.
func onlyGeoChanged(before, after panel.Config) bool {
	if reflect.DeepEqual(before.GeoUpdate, after.GeoUpdate) {
		return false
	}
	before.GeoUpdate = after.GeoUpdate
	return reflect.DeepEqual(before, after)
}

// Panel.Start reports startup errors by panicking. Contain those failures
// only while replacing a running instance, and retire the partial generation
// before attempting to bind any of its ports again.
func startReplacement(candidate *panel.Panel, config *panel.Config) (ready *panel.Panel) {
	defer func() {
		if recover() != nil {
			candidate.Close()
			ready = nil
		}
	}()
	log.SetReportCaller(config.LogConfig != nil && config.LogConfig.Level == "debug")
	candidate.Start()
	return candidate
}

func replacePanel(current *panel.Panel, previous, next *panel.Config) (*panel.Panel, bool) {
	current.Close()
	if ready := startReplacement(panel.New(next), next); ready != nil {
		return ready, true
	}
	log.Warn("Reload failed, restarting with the previous configuration")
	return startReplacement(current.RestartCopy(), previous), false
}
