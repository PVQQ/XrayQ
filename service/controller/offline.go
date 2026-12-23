package controller

import (
	"errors"
	"time"

	"xrayq/api"
	"xrayq/api/newV2board"
)

// Fetch both halves before opening an offline-capable listener. A partial
// refresh must not overwrite a known-good snapshot with mixed generations.
func (c *Controller) initialData() (*api.NodeInfo, *[]api.UserInfo, error) {
	node, err := c.apiClient.GetNodeInfo()
	if c.offline == nil {
		return node, nil, err
	}
	var users *[]api.UserInfo
	if err == nil {
		users, err = c.apiClient.GetUserList()
	}
	if err == nil {
		c.clearOffline()
		return node, users, nil
	}
	if !errors.Is(err, newV2board.ErrUnavailable) {
		c.clearOffline()
		return nil, nil, err
	}
	node, users, until, fallbackErr := c.offline.Restore(time.Now())
	if fallbackErr != nil {
		return nil, nil, errors.Join(err, fallbackErr)
	}
	c.offlineUntil = until
	c.restored = true
	c.logger.Warnf("Panel unavailable, using cached Vision users until %s", until.UTC().Format(time.RFC3339))
	return node, users, nil
}

func (c *Controller) clearOffline() {
	if c.offline != nil && c.offline.Clear() != nil {
		c.logger.Error("Could not invalidate offline snapshot")
	}
}

func (c *Controller) rejectOffline(err error) {
	if c.offline == nil || errors.Is(err, newV2board.ErrUnavailable) {
		return
	}
	c.clearOffline()
	if (c.restored || errors.Is(err, newV2board.ErrDenied)) && (!c.offlineUntil.IsZero() || !c.offline.Deadline(time.Now()).IsZero()) {
		c.expireOffline()
	}
}

func (c *Controller) saveOffline() {
	if c.offline == nil {
		return
	}
	verified := time.Now()
	c.restored = false
	c.offlineUntil = c.offline.Deadline(verified)
	c.retryRevokeAt = time.Time{}
	if err := c.offline.Record(*c.userList, verified); err != nil {
		c.clearOffline()
		c.logger.Error("Could not save offline snapshot")
	}
}

// A failed pull never renews live or restored access. Keep polling after
// expiry so a complete refresh can reauthorize users without a restart.
func (c *Controller) expireOffline() {
	c.logger.Warn("Offline authorization ended, removing cached users")
	c.offlineUntil = time.Time{}
	c.retryRevokeAt = time.Time{}
	c.restored = false
	c.clearOffline()
	c.apiClient.(*newV2board.APIClient).InvalidateCache()
	tags := make([]string, 0, len(*c.userList))
	for _, user := range *c.userList {
		tags = append(tags, c.buildUserTag(&user))
	}
	if len(tags) > 0 {
		if err := c.removeUsers(tags, c.Tag); err != nil {
			c.logger.Error("Failed to remove cached user, retrying in five seconds")
			c.retryRevokeAt = time.Now().Add(5 * time.Second)
		}
	}
}
