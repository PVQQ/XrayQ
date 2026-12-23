package controller

import (
	"errors"
	"os"
	"runtime"

	"xrayq/api"
	"xrayq/api/newV2board"
	"github.com/xtls/xray-core/features/stats"
)

func (c *Controller) openJournal() error {
	if c.panelType != "Xboard" || c.config.DisableUploadTraffic {
		return nil
	}
	dir, mode := os.Getenv("XRAYQ_TRAFFIC_DIR"), os.Getenv("XRAYQ_TRAFFIC_MODE")
	if mode == "off" || (runtime.GOOS != "linux" && dir == "" && mode == "") {
		return nil
	}
	if mode != "" && mode != "retry-once" && mode != "manual" {
		return errors.New("XRAYQ_TRAFFIC_MODE must be retry-once, manual or off")
	}
	j, err := newV2board.OpenJournal(dir, c.clientInfo)
	if err != nil {
		return err
	}
	c.journal = j
	if n := len(j.ReviewIDs()); n > 0 {
		c.logger.Warnf("%d unconfirmed traffic batches, run xrayq traffic for review", n)
	}
	return nil
}

type sample struct {
	counter stats.Counter
	sent    int64
}

func (c *Controller) record(rows []api.UserTraffic, counters []sample) error {
	if c.journal != nil {
		if err := c.journal.Enqueue(rows); err != nil {
			return err
		}
	} else if !c.config.DisableUploadTraffic && len(rows) > 0 {
		if err := c.apiClient.ReportUserTraffic(&rows); err != nil {
			return err
		}
	}
	// Keep bytes transferred while the journal write or HTTP request ran.
	for _, s := range counters {
		s.counter.Add(-s.sent)
	}
	return nil
}

// A nil filter saves all users before a tag change or shutdown. For
// revocation, save only removed users without resetting anyone else's sample.
func (c *Controller) checkpoint(removed []string) error {
	if c.journal == nil {
		return nil
	}
	filter := make(map[string]bool, len(removed))
	for _, tag := range removed {
		filter[tag] = true
	}
	var rows []api.UserTraffic
	var samples []sample
	for _, u := range *c.userList {
		tag := c.buildUserTag(&u)
		if removed != nil && !filter[tag] {
			continue
		}
		up, down, a, b := c.getTraffic(tag)
		if up == 0 && down == 0 {
			continue
		}
		rows = append(rows, api.UserTraffic{UID: u.UID, Upload: up, Download: down})
		if a != nil {
			samples = append(samples, sample{a, up})
		}
		if b != nil {
			samples = append(samples, sample{b, down})
		}
	}
	return c.record(rows, samples)
}
