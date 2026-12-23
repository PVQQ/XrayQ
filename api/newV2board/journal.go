package newV2board

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"xrayq/api"
	"xrayq/internal/nodestate"
)

// Totals use the existing Xboard V2 wire order: upload, download. Never
// persist emails, user credentials, or client addresses.
type totals map[int][2]int64

type trafficBatch struct {
	ID      string    `json:"id"`
	Started time.Time `json:"started"`
	Bytes   totals    `json:"bytes"`
	// Zero is reserved for legacy and explicitly manual batches. Old
	// readers also keep new markers in review instead of replaying them.
	Attempts uint8 `json:"attempts,omitempty"`
}

type journalData struct {
	Pending totals         `json:"pending"`
	Review  []trafficBatch `json:"review"`
}

// TrafficJournal has one writer: the controller's sync loop. Shutdown waits
// for the loop, and maintenance commands use the same exclusive file lock.
type TrafficJournal struct {
	store  *nodestate.Store
	state  journalData
	failed bool
	manual bool
}

func OpenJournal(dir string, node api.ClientInfo) (*TrafficJournal, error) {
	if dir == "" {
		var err error
		dir, err = nodestate.DefaultDir("traffic")
		if err != nil {
			return nil, fmt.Errorf("configure XRAYQ_TRAFFIC_DIR or disable with XRAYQ_TRAFFIC_MODE=off: %w", err)
		}
	}
	s, err := nodestate.Open(dir, "xboard-traffic", node)
	if err != nil {
		return nil, err
	}
	j := &TrafficJournal{store: s, manual: os.Getenv("XRAYQ_TRAFFIC_MODE") == "manual"}
	if err = s.Load(&j.state); err != nil && !errors.Is(err, nodestate.ErrMissing) {
		s.Close()
		return nil, err
	}
	if j.state.Pending == nil {
		j.state.Pending = make(totals)
	}
	return j, nil
}

func (j *TrafficJournal) Close() { j.store.Close() }

func (j *TrafficJournal) commit(data journalData) error {
	if j.failed {
		return errors.New("traffic journal stopped after a storage failure")
	}
	var err error
	if len(data.Pending) == 0 && len(data.Review) == 0 {
		// A drained journal must not pin an obsolete panel credential.
		err = j.store.Clear()
	} else {
		err = j.store.Save(data)
	}
	if err != nil {
		// A directory sync can fail after rename. Do not reuse an uncertain state.
		j.failed = true
		return errors.New("traffic journal write failed, check storage before restarting")
	}
	j.state = data
	return nil
}

func (t totals) add(id int, up, down int64) error {
	prev := t[id]
	if id <= 0 || up < 0 || down < 0 || up > math.MaxInt64-prev[0] || down > math.MaxInt64-prev[1] {
		return errors.New("invalid traffic delta or counter overflow")
	}
	t[id] = [2]int64{prev[0] + up, prev[1] + down}
	return nil
}

// Enqueue commits the sampled bytes before the caller subtracts any counters.
func (j *TrafficJournal) Enqueue(rows []api.UserTraffic) error {
	if len(rows) == 0 {
		return nil
	}
	data := j.state
	data.Pending = maps.Clone(data.Pending)
	for _, r := range rows {
		if err := data.Pending.add(r.UID, r.Upload, r.Download); err != nil {
			return err
		}
	}
	return j.commit(data)
}

// A read-only conditional GET makes common panel outages safe to retry. It
// must not update the ETags used by the actual controller sync.
var errQueued = errors.New("traffic remains queued, panel or storage unavailable")

func (c *APIClient) checkPush() error {
	if c.prefix != xboardV2 {
		return errQueued
	}
	tag := c.eTags["node"]
	r, err := c.client.R().SetHeader("If-None-Match", tag).Get(c.prefix + "config")
	if err != nil || r == nil {
		return errQueued
	}
	if r.StatusCode() == 304 && tag != "" {
		return nil
	}
	if r.StatusCode() == 401 || r.StatusCode() == 403 {
		return fmt.Errorf("%w: %w", ErrDenied, errQueued)
	}
	var cfg serverConfig
	if !r.IsSuccess() || json.Unmarshal(r.Body(), &cfg) != nil || cfg.ServerPort <= 0 || cfg.ServerPort > 65535 {
		return errQueued
	}
	want := strings.ToLower(c.NodeType)
	if want == "v2ray" {
		want = "vmess"
		if c.EnableVless {
			want = "vless"
		}
	}
	if cfg.Protocol != want {
		return errQueued
	}
	return nil
}

// At most one POST per cycle. A retry keeps its original payload separate
// from newer samples, even when both include the same user.
func (j *TrafficJournal) Flush(client api.API) error {
	next := j.state
	index := slices.IndexFunc(next.Review, func(b trafficBatch) bool { return b.Attempts != 0 })
	if index < 0 && len(next.Pending) == 0 {
		return nil
	}
	if j.failed {
		return errors.New("traffic journal stopped after a storage failure")
	}
	if index >= 0 {
		b := next.Review[index]
		// The process stopped after committing its final attempt. Whether
		// the panel saw it is unknowable. Never grant a third attempt.
		if b.Attempts >= 2 {
			return j.finish(index, fmt.Errorf("traffic batch %s interrupted on final attempt, no further retries", b.ID))
		}
		if j.manual {
			next.Review = slices.Clone(next.Review)
			next.Review[index].Attempts = 0
			return errors.Join(fmt.Errorf("traffic batch %s moved to manual review", b.ID), j.commit(next))
		}
	}
	c, ok := client.(*APIClient)
	if !ok {
		return errQueued
	}
	if err := c.checkPush(); err != nil {
		return err
	}
	// Commit the attempt before POST. Lost responses and crashes consume
	// the same budget. A failed read-only preflight consumes none.
	next.Review = slices.Clone(next.Review)
	if index < 0 {
		index = len(next.Review)
		next.Review = append(next.Review, trafficBatch{ID: rand.Text(), Started: time.Now().UTC(), Bytes: next.Pending})
		next.Pending = make(totals)
	}
	if !j.manual {
		next.Review[index].Attempts++
	}
	batch := next.Review[index]
	if err := j.commit(next); err != nil {
		return err
	}
	if batch.Attempts == 2 {
		log.Warnf("node %d retrying traffic batch %s from %s once, possible duplicate charge", c.NodeID, batch.ID, batch.Started.UTC().Format(time.RFC3339))
	}
	if err := c.post("push", batch.Bytes); err != nil {
		switch batch.Attempts {
		case 0:
			return fmt.Errorf("traffic batch %s requires review, automatic replay disabled: %w", batch.ID, err)
		case 1:
			return fmt.Errorf("traffic batch %s unconfirmed, will retry once, possible duplicate charge: %w", batch.ID, err)
		default:
			return j.finish(index, fmt.Errorf("traffic batch %s unconfirmed after two attempts, no further retries: %w", batch.ID, err))
		}
	}
	return j.finish(index, nil)
}

func (j *TrafficJournal) finish(index int, result error) error {
	next := j.state
	next.Review = slices.Delete(slices.Clone(next.Review), index, index+1)
	return errors.Join(result, j.commit(next))
}

func (j *TrafficJournal) ReviewIDs() []string {
	ids := make([]string, 0, len(j.state.Review))
	for _, b := range j.state.Review {
		if b.Attempts == 0 {
			ids = append(ids, b.ID)
		}
	}
	return ids
}

// Resolve requires an exact local batch ID. No HTTP request is sent by the CLI.
func (j *TrafficJournal) Resolve(id string, requeue bool) error {
	data := j.state
	for i, b := range data.Review {
		if b.ID != id || b.Attempts != 0 {
			continue
		}
		if requeue {
			data.Pending = maps.Clone(data.Pending)
			for uid, pair := range b.Bytes {
				if err := data.Pending.add(uid, pair[0], pair[1]); err != nil {
					return err
				}
			}
		}
		data.Review = slices.Delete(slices.Clone(data.Review), i, i+1)
		return j.commit(data)
	}
	return errors.New("unknown or already resolved batch")
}

func (j *TrafficJournal) Report(details bool) any {
	// Never expose a retry as an actionable manual batch.
	report := map[string]any{"pending_users": len(j.state.Pending)}
	if details {
		report["pending"] = j.state.Pending
	}
	review := make([]any, 0, len(j.state.Review))
	for _, b := range j.state.Review {
		var row any = map[string]any{"id": b.ID, "started": b.Started, "users": len(b.Bytes)}
		if details {
			row = b
		}
		if b.Attempts == 0 {
			review = append(review, row)
		} else {
			report["automatic"] = row
			report["attempts"] = b.Attempts
		}
	}
	report["review"] = review
	return report
}
