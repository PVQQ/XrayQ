package limiter

import (
	"xrayq/api"
	"testing"
)

func TestXboardDeviceLimit(t *testing.T) {
	l := New()
	if err := l.AddInboundLimiter("test", 0, &[]api.UserInfo{{UID: 1, Email: "a", DeviceLimit: 1}, {UID: 2, Email: "b", DeviceLimit: 1}}, nil); err != nil {
		t.Fatal(err)
	}
	reject := func(user, ip string) bool {
		_, _, denied := l.GetUserBucket("test", "test|"+user, ip, true)
		return denied
	}
	if reject("a|1", "192.0.2.1") || reject("a|1", "192.0.2.1") || !reject("a|1", "192.0.2.2") {
		t.Fatal("first interval not enforced")
	}
	if reject("b|2", "192.0.2.1") {
		t.Fatal("different users behind NAT")
	}
	online, err := l.GetOnlineDevice("test")
	if err != nil || len(*online) != 2 {
		t.Fatal("expected two devices")
	}
	info, _ := l.InboundInfo.Load("test")
	info.(*InboundInfo).SetAliveList(map[int]int{1: 1, 2: 1})
	if reject("a|1", "192.0.2.1") || reject("b|2", "192.0.2.1") || !reject("a|1", "192.0.2.2") {
		t.Fatal("panel counts must not reject the user's existing IP")
	}
}
