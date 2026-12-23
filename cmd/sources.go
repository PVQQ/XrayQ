package cmd

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"xrayq/common/compat"
)

// A read-only snapshot. Do not call a public IP service, open sockets,
// or expose other addresses on the host.
func checkSources(w io.Writer, plans []compat.SourcePlan, interfaces func() ([]net.Addr, error)) error {
	if len(plans) == 0 {
		fmt.Fprintln(w, "No source pool or fixed sendThrough IP configured.")
		return nil
	}
	addrs, err := interfaces()
	if err != nil {
		return errors.New("cannot list local interface addresses")
	}
	local := map[netip.Addr]bool{}
	for _, addr := range addrs {
		if network, ok := addr.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(network.IP); ok {
				local[ip.Unmap()] = true
			}
		}
	}
	fmt.Fprintln(w, "Local source IPs for new connections (configuration snapshot, before NAT):")
	missing := 0
	for _, plan := range plans {
		ips := plan.Addresses
		active := ips[plan.Current]
		family := "IPv6"
		if active.Is4() {
			family = "IPv4"
		}
		fmt.Fprintf(w, "%q %s | scheduled: %s", plan.Tag, family, active)
		choice := "none"
		for i := range ips {
			candidate := ips[(plan.Current+i)%len(ips)]
			if local[candidate] {
				choice = candidate.String()
				break
			}
		}
		fmt.Fprintf(w, " | first local: %s", choice)
		if plan.Next.IsZero() {
			fmt.Fprintln(w, " | fixed")
		} else {
			fmt.Fprintf(w, " | next: %s at %s\n", ips[plan.Following], plan.Next.Format(time.RFC3339))
		}
		for _, ip := range ips {
			if !local[ip] {
				missing++
				fmt.Fprintf(w, "  missing: %s\n", ip)
			}
		}
	}
	if missing != 0 {
		return fmt.Errorf("%d configured source IP(s) missing from local interfaces", missing)
	}
	return nil
}
