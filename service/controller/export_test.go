package controller

// Invoke one synchronous panel poll from integration tests.
func (c *Controller) PollOnce() error { return c.nodeInfoMonitor() }
