package controller

import (
	"context"
	"fmt"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy"

	"xrayq/api"
	"xrayq/common/limiter"
)

func (c *Controller) removeInbound(tag string) error {
	err := c.ibm.RemoveHandler(context.Background(), tag)
	if err == nil {
		c.dispatcher.SetFilter(tag, nil)
	}
	return err
}

func (c *Controller) removeOutbound(tag string) error {
	err := c.obm.RemoveHandler(context.Background(), tag)
	return err
}

func (c *Controller) addInbound(config *core.InboundHandlerConfig) error {
	rawHandler, err := core.CreateObject(c.server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(inbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	// A tag owned by another listener must keep its filter and sockets.
	if existing, _ := c.ibm.GetHandler(context.Background(), config.Tag); existing != nil {
		_ = handler.Close()
		return fmt.Errorf("inbound tag already in use")
	}
	err = c.dispatcher.SetFilter(config.Tag, c.config.SniffingExclusions)
	if err != nil {
		return err
	}
	if err := c.ibm.AddHandler(context.Background(), handler); err != nil {
		// The running Xray manager registers the tag before starting sockets.
		// Remove only the failed instance, so a later pull can try again.
		if current, _ := c.ibm.GetHandler(context.Background(), config.Tag); current == handler {
			_ = c.removeInbound(config.Tag)
		} else {
			_ = handler.Close()
			if current == nil {
				_ = c.dispatcher.SetFilter(config.Tag, nil)
			}
		}
		return err
	}
	return nil
}

func (c *Controller) addOutbound(config *core.OutboundHandlerConfig) error {
	rawHandler, err := core.CreateObject(c.server, config)
	if err != nil {
		return err
	}
	handler, ok := rawHandler.(outbound.Handler)
	if !ok {
		return fmt.Errorf("not an InboundHandler: %s", err)
	}
	if err := c.obm.AddHandler(context.Background(), handler); err != nil {
		if c.obm.GetHandler(config.Tag) == handler {
			_ = c.removeOutbound(config.Tag)
		} else {
			_ = handler.Close()
		}
		return err
	}
	return nil
}

func (c *Controller) addUsers(users []*protocol.User, tag string, applied func(int)) error {
	handler, err := c.ibm.GetHandler(context.Background(), tag)
	if err != nil {
		return fmt.Errorf("no such inbound tag: %s", err)
	}
	inboundInstance, ok := handler.(proxy.GetInbound)
	if !ok {
		return fmt.Errorf("handler %s has not implemented proxy.GetInbound", tag)
	}

	userManager, ok := inboundInstance.GetInbound().(proxy.UserManager)
	if !ok {
		return fmt.Errorf("handler %s has not implemented proxy.UserManager", tag)
	}
	var first error
	for i, item := range users {
		err := addUser(userManager, item)
		if err != nil {
			if applied == nil {
				return err
			}
			if first == nil {
				first = err
			}
			continue
		}
		if applied != nil {
			applied(i)
		}
	}
	return first
}

func addUser(manager proxy.UserManager, item *protocol.User) error {
	if item == nil {
		return fmt.Errorf("invalid user record")
	}
	user, err := item.ToMemoryUser()
	if err != nil {
		return err
	}
	return manager.AddUser(context.Background(), user)
}

func (c *Controller) removeUsers(users []string, tag string) error {
	handler, err := c.ibm.GetHandler(context.Background(), tag)
	if err != nil {
		return fmt.Errorf("no such inbound tag: %w", err)
	}
	instance, ok := handler.(proxy.GetInbound)
	if !ok {
		return fmt.Errorf("handler does not implement proxy.GetInbound")
	}
	manager, ok := instance.GetInbound().(proxy.UserManager)
	if !ok {
		return fmt.Errorf("inbound does not implement proxy.UserManager")
	}
	removed, err := revokeAll(manager, users)
	if len(removed) == 0 {
		return err
	}
	// Counters outlive the credentials. Save them while their UIDs are known.
	if saveErr := c.checkpoint(removed); saveErr != nil {
		c.logger.Error(saveErr)
	}
	gone := make(map[string]bool, len(removed))
	for _, email := range removed {
		gone[email] = true
	}
	remaining := make([]api.UserInfo, 0, len(*c.userList))
	for _, u := range *c.userList {
		if gone[c.buildUserTag(&u)] {
			// A later expiry must not overwrite replacement limits.
			delete(c.limitedUsers, u)
			delete(c.warnedUsers, u)
			continue
		}
		remaining = append(remaining, u)
	}
	c.userList = &remaining
	return err
}

// Keep failed removals in the live list so the next sync retries them.
func revokeAll(manager proxy.UserManager, users []string) (removed []string, first error) {
	for _, email := range users {
		if err := manager.RemoveUser(context.Background(), email); err != nil {
			if first == nil {
				first = err
			}
		} else {
			removed = append(removed, email)
		}
	}
	return removed, first
}

func (c *Controller) getTraffic(email string) (up int64, down int64, upCounter stats.Counter, downCounter stats.Counter) {
	upName := "user>>>" + email + ">>>traffic>>>uplink"
	downName := "user>>>" + email + ">>>traffic>>>downlink"
	upCounter = c.stm.GetCounter(upName)
	downCounter = c.stm.GetCounter(downName)
	if upCounter != nil && upCounter.Value() != 0 {
		up = upCounter.Value()
	} else {
		upCounter = nil
	}
	if downCounter != nil && downCounter.Value() != 0 {
		down = downCounter.Value()
	} else {
		downCounter = nil
	}
	return up, down, upCounter, downCounter
}

func (c *Controller) AddInboundLimiter(tag string, nodeSpeedLimit uint64, userList *[]api.UserInfo, globalDeviceLimitConfig *limiter.GlobalDeviceLimitConfig) error {
	err := c.dispatcher.Limiter.AddInboundLimiter(tag, nodeSpeedLimit, userList, globalDeviceLimitConfig)
	return err
}

func (c *Controller) UpdateInboundLimiter(tag string, updatedUserList *[]api.UserInfo) error {
	err := c.dispatcher.Limiter.UpdateInboundLimiter(tag, updatedUserList)
	return err
}

func (c *Controller) DeleteInboundLimiter(tag string) error {
	err := c.dispatcher.Limiter.DeleteInboundLimiter(tag)
	return err
}

func (c *Controller) GetOnlineDevice(tag string) (*[]api.OnlineUser, error) {
	return c.dispatcher.Limiter.GetOnlineDevice(tag)
}

func (c *Controller) UpdateRule(tag string, newRuleList []api.DetectRule) error {
	err := c.dispatcher.RuleManager.UpdateRule(tag, newRuleList)
	return err
}

func (c *Controller) GetDetectResult(tag string) (*[]api.DetectResult, error) {
	return c.dispatcher.RuleManager.GetDetectResult(tag)
}
