package panel

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const metaBase = "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/"

// GeoUpdate is global. systemd handles the clock, the running proxy only
// receives an authenticated request to reload already checked local assets.
type GeoUpdate struct {
	Enabled          *bool // nil keeps installations without a GeoUpdate section enabled.
	GeoIPURL         string
	GeoSiteURL       string
	GeoIPSHA256URL   string
	GeoSiteSHA256URL string
	Frequency        string
	Weekday          string
	DayOfMonth       int
	Time             string
	TimeZone         string
}

type GeoPlan struct {
	Enabled                              bool
	Calendar                             string
	GeoIP, GeoSite, GeoIPSum, GeoSiteSum string
}

var (
	clockPattern = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	zonePattern  = regexp.MustCompile(`^[a-zA-Z0-9_+/-]+$`)
)

func (u GeoUpdate) Plan() (GeoPlan, error) {
	var p GeoPlan
	p.Enabled = u.Enabled == nil || *u.Enabled
	if u.GeoIPURL == "" {
		u.GeoIPURL = metaBase + "geoip.dat"
	}
	if u.GeoSiteURL == "" {
		u.GeoSiteURL = metaBase + "geosite.dat"
	}
	if u.GeoIPSHA256URL == "" {
		u.GeoIPSHA256URL = u.GeoIPURL + ".sha256sum"
	}
	if u.GeoSiteSHA256URL == "" {
		u.GeoSiteSHA256URL = u.GeoSiteURL + ".sha256sum"
	}
	for _, s := range []string{u.GeoIPURL, u.GeoSiteURL, u.GeoIPSHA256URL, u.GeoSiteSHA256URL} {
		parsed, err := url.Parse(s)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Path == "" || strings.HasSuffix(parsed.Path, "/") ||
			len(s) > 2048 || strings.ContainsAny(s, "?# \t\r\n") {
			return p, errors.New("GeoUpdate needs HTTPS file URLs without credentials, query strings or fragments")
		}
	}
	if u.GeoIPURL == u.GeoSiteURL || u.GeoIPSHA256URL == u.GeoSiteSHA256URL {
		return p, errors.New("GeoUpdate needs separate IP and domain sources")
	}
	if u.Time == "" {
		u.Time = "09:55"
	}
	if !clockPattern.MatchString(u.Time) {
		return p, errors.New("GeoUpdate.Time must be HH:MM")
	}
	if u.TimeZone == "" {
		u.TimeZone = "UTC"
	}
	if !zonePattern.MatchString(u.TimeZone) || (u.TimeZone != "UTC" && !strings.Contains(u.TimeZone, "/")) {
		return p, errors.New("GeoUpdate.TimeZone must be UTC or an IANA time zone")
	}
	if _, err := time.LoadLocation(u.TimeZone); err != nil {
		return p, errors.New("unknown GeoUpdate.TimeZone")
	}
	if u.Weekday == "" {
		u.Weekday = "Sun"
	}
	day := ""
	for _, abbr := range []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"} {
		if strings.EqualFold(u.Weekday, abbr) {
			day = abbr
			break
		}
	}
	if day == "" {
		return p, errors.New("GeoUpdate.Weekday must be Mon, Tue, Wed, Thu, Fri, Sat or Sun")
	}
	if u.DayOfMonth == 0 {
		u.DayOfMonth = 1
	}
	if u.DayOfMonth < 1 || u.DayOfMonth > 28 {
		return p, errors.New("GeoUpdate.DayOfMonth must be 1 to 28")
	}
	switch strings.ToLower(u.Frequency) {
	case "daily":
		p.Calendar = "*-*-*"
	case "", "weekly":
		p.Calendar = day + " *-*-*"
	case "monthly":
		p.Calendar = fmt.Sprintf("*-*-%02d", u.DayOfMonth)
	default:
		return p, errors.New("GeoUpdate.Frequency must be daily, weekly or monthly")
	}
	p.Calendar += " " + u.Time + ":00 " + u.TimeZone
	p.GeoIP, p.GeoSite, p.GeoIPSum, p.GeoSiteSum = u.GeoIPURL, u.GeoSiteURL, u.GeoIPSHA256URL, u.GeoSiteSHA256URL
	return p, nil
}
