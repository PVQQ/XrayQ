package compat

import (
	"net"
	"runtime"
	"slices"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func TestXboardSourceNext(t *testing.T) {
	for _, tc := range []struct{ options, now, want string }{
		{`"intervalMinutes":30`, "1969-12-31T23:59:59Z", "1970-01-01T00:00:00Z"},
		{`"intervalMinutes":30`, "2026-12-31T23:59:59Z", "2027-01-01T00:00:00Z"},
		{`"intervalMinutes":30`, "2027-01-01T00:00:00Z", "2027-01-01T00:30:00Z"},
		{`"dailyAt":["23:00","08:00"],"utcOffset":"+08:00"`, "2026-12-31T15:00:00Z", "2027-01-01T08:00:00+08:00"},
		{`"dailyAt":["17:00","09:15"],"utcOffset":"-03:30"`, "2026-11-30T12:44:59Z", "2026-11-30T09:15:00-03:30"},
		{`"dailyAt":["00:00"]`, "2028-02-28T00:00:00Z", "2028-02-29T00:00:00Z"},
	} {
		p := testPool(t, `{"ipv6":["2001:db8::1","2001:db8::2"],`+tc.options+`}`)
		now, err := time.Parse(time.RFC3339, tc.now)
		if err != nil {
			t.Fatal(err)
		}
		next := p.next(now)
		if next.Format(time.RFC3339) != tc.want || !next.After(now) || p.slot(next) != p.slot(now)+1 || p.slot(next.Add(-time.Nanosecond)) != p.slot(now) {
			t.Fatalf("%v: next slot at %v", tc, next)
		}
	}
}

// In New York, 2027-03-14 02:00 jumps to 03:00 and 2027-11-07 02:00 returns
// to 01:00. Each daily time happens once, and next always matches the slots.
func TestXboardSourceTimeZone(t *testing.T) {
	const five = `{"ipv6":["2001:db8::1","2001:db8::2","2001:db8::3","2001:db8::4","2001:db8::5"],`
	for _, tc := range []struct {
		options, from, to string
		want              []string
	}{
		{`"dailyAt":["00:30","08:00","16:00"],"timeZone":"America/New_York"`, "2027-03-13T12:00:00-05:00", "2027-03-15T00:00:00-04:00",
			[]string{"2027-03-13T16:00:00-05:00", "2027-03-14T00:30:00-05:00", "2027-03-14T08:00:00-04:00", "2027-03-14T16:00:00-04:00"}},
		{`"dailyAt":["00:30","08:00","16:00"],"timeZone":"America/New_York"`, "2027-11-07T00:00:00-04:00", "2027-11-08T01:00:00-05:00",
			[]string{"2027-11-07T00:30:00-04:00", "2027-11-07T08:00:00-05:00", "2027-11-07T16:00:00-05:00", "2027-11-08T00:30:00-05:00"}},
		// Skipped and repeated times.
		{`"dailyAt":["02:10","02:40","03:05"],"timeZone":"America/New_York"`, "2027-03-14T00:00:00-05:00", "2027-03-15T02:20:00-04:00",
			[]string{"2027-03-14T03:00:00-04:00", "2027-03-14T03:05:00-04:00", "2027-03-15T02:10:00-04:00"}},
		{`"dailyAt":["01:00","01:30","02:00"],"timeZone":"America/New_York"`, "2027-11-07T00:00:00-04:00", "2027-11-08T01:10:00-05:00",
			[]string{"2027-11-07T01:00:00-04:00", "2027-11-07T01:30:00-04:00", "2027-11-07T02:00:00-05:00", "2027-11-08T01:00:00-05:00"}},
		// The repeated hour starts on the previous day.
		{`"dailyAt":["00:00","23:30"],"timeZone":"America/Havana"`, "2027-11-06T23:00:00-04:00", "2027-11-08T00:10:00-05:00",
			[]string{"2027-11-06T23:30:00-04:00", "2027-11-07T00:00:00-04:00", "2027-11-07T23:30:00-05:00", "2027-11-08T00:00:00-05:00"}},
		{`"dailyAt":["12:00"],"timeZone":"UTC"`, "2027-01-01T00:00:00Z", "2027-01-02T00:00:00Z", []string{"2027-01-01T12:00:00Z"}},
	} {
		p := testPool(t, five+tc.options+`}`)
		now, _ := time.Parse(time.RFC3339, tc.from)
		end, _ := time.Parse(time.RFC3339, tc.to)
		var got []string
		next := p.next(now)
		for slot := p.slot(now); now.Before(end); now = now.Add(time.Minute) {
			switch s := p.slot(now); {
			case s < slot:
				t.Fatalf("%v: went back at %v", tc, now)
			case s > slot:
				if !next.Equal(now) {
					t.Fatalf("%v: switched at %v, announced %v", tc, now, next)
				}
				got = append(got, next.Format(time.RFC3339))
				slot, next = s, p.next(now)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %v\nwant %v", tc.options, got, tc.want)
		}
	}
	// Two skipped times: move on by two, or all the way round a list of two.
	at, _ := time.Parse(time.RFC3339, "2027-03-14T01:00:00-05:00")
	for _, tc := range []struct {
		ips, at string
		steps   int
	}{
		{five, "2027-03-14T03:00:00-04:00", 2},
		{`{"ipv6":["2001:db8::1","2001:db8::2"],`, "2027-03-14T12:00:00-04:00", 1},
	} {
		file := configFile(t, `[{"tag":"a","protocol":"freedom","sendThroughPool":`+tc.ips+`"dailyAt":["02:10","02:40","12:00"],"timeZone":"America/New_York"}}]`)
		out, policies, err := LoadOutbounds(file)
		if err != nil {
			t.Fatal(err)
		}
		plan := policies.SourcePlans(out, at)[0]
		if plan.Next.Format(time.RFC3339) != tc.at || plan.Following != (plan.Current+tc.steps)%len(plan.Addresses) {
			t.Errorf("announced %+v", plan)
		}
	}
	// A daily schedule also works before 1970.
	old := testPool(t, five+`"dailyAt":["00:00","12:00"]}`)
	if a, b := old.slot(time.Unix(-30, 0)), old.slot(time.Unix(-43230, 0)); a != -1 || b != -2 {
		t.Error("before 1970:", a, b)
	}
	// Outside summer time a zone picks the same address as its fixed offset.
	at = time.Date(2027, 1, 5, 17, 0, 0, 0, time.UTC)
	const daily = `"dailyAt":["00:30","08:00","16:00"],`
	if testPool(t, five+daily+`"timeZone":"America/New_York"}`).slot(at) != testPool(t, five+daily+`"utcOffset":"-05:00"}`).slot(at) {
		t.Error("zone and offset disagree")
	}
}

// Observe the source from the receiving side. After the boundary, sending
// on the old UDP socket must still use the old source and port.
func TestXboardSourceRotationLiveUDP(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux loopback aliases")
	}
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	addr := peer.LocalAddr().(*net.UDPAddr)
	dst := xnet.UDPDestination(xnet.IPAddress(addr.IP), xnet.Port(addr.Port))
	ctx := testPoolContext(t, `{"ipv4":["127.0.0.1","127.0.0.2"],"intervalMinutes":1}`, addr.Port)
	dial := &guardedDialer{new(internet.DefaultSystemDialer)}
	open := func(sec int64) net.Conn {
		t.Helper()
		c, err := dial.dial(ctx, nil, dst, nil, func() time.Time { return time.Unix(sec, 0) })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	read := func(c net.Conn, want string) int {
		t.Helper()
		if _, err := c.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		peer.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, remote, err := peer.ReadFromUDP(make([]byte, 1))
		if err != nil || remote.IP.String() != want {
			t.Fatalf("expected %s, got %v (%v)", want, remote, err)
		}
		return remote.Port
	}
	first := open(59)
	port := read(first, "127.0.0.1")
	read(open(60), "127.0.0.2")
	if read(first, "127.0.0.1") != port {
		t.Fatal("UDP socket was replaced")
	}
}
