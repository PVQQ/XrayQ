package controller

import (
	"fmt"
	"time"
)

type intervalSource interface{ Intervals() (int, int) }

func (c *Config) ValidateIntervals() error {
	for name, v := range map[string]int{"UpdatePeriodic": c.UpdatePeriodic, "PullInterval": c.PullInterval, "PushInterval": c.PushInterval} {
		if v < 0 || v > 86400 {
			return fmt.Errorf("%s must be 0 to 86400 seconds", name)
		}
	}
	return nil
}

func (c *Config) intervals(source intervalSource) (time.Duration, time.Duration) {
	var pull, push int
	if c.UsePanelInterval && source != nil {
		pull, push = source.Intervals()
	}
	resolve := func(local, remote int) time.Duration {
		seconds := c.UpdatePeriodic
		if seconds <= 0 {
			seconds = 60
		}
		if remote > 0 && remote <= 86400 {
			seconds = remote
		}
		if local > 0 {
			seconds = local
		}
		return time.Duration(seconds) * time.Second
	}
	return resolve(c.PullInterval, pull), resolve(c.PushInterval, push)
}

// Keep independent deadlines. A fast pull must never postpone a slower push.
// Run in one goroutine to serialize user replacement and traffic accounting.
func (c *Controller) syncLoop() {
	defer close(c.done)
	source, _ := c.apiClient.(intervalSource)
	lastPull, lastPush := c.lastReport, c.lastReport
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		pull, push := c.config.intervals(source)
		if !c.offlineUntil.IsZero() {
			pull = c.offline.PullInterval(pull)
		}
		pullAt, pushAt := lastPull.Add(pull), lastPush.Add(push)
		delay := min(time.Until(pullAt), time.Until(pushAt))
		if !c.offlineUntil.IsZero() {
			delay = min(delay, time.Until(c.offlineUntil))
		}
		if !c.retryRevokeAt.IsZero() {
			delay = min(delay, time.Until(c.retryRevokeAt))
		}
		timer.Reset(delay)
		select {
		case <-c.stop:
			return
		case <-timer.C:
		}
		now := time.Now()
		if (!c.offlineUntil.IsZero() && !now.Before(c.offlineUntil)) ||
			(!c.retryRevokeAt.IsZero() && !now.Before(c.retryRevokeAt)) {
			c.expireOffline()
		}
		// Report before revoking users when deadlines coincide.
		if !time.Now().Before(pushAt) {
			if err := c.userInfoMonitor(); err != nil {
				c.logger.Print(err)
			}
			lastPush = time.Now()
		}
		if !time.Now().Before(pullAt) {
			if err := c.nodeInfoMonitor(); err != nil {
				c.logger.Print(err)
			}
			lastPull = time.Now()
		}
	}
}
