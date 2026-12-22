package core

import (
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strings"
	"time"
)

// All cookies are pinned to an exact origin. Returning the entire domain as a
// public suffix additionally prevents the standard jar from widening scope.
type exactSuffix struct{}

func (exactSuffix) PublicSuffix(domain string) string { return domain }
func (exactSuffix) String() string                    { return "Galleton exact-origin isolation" }

func defaultCookiePath(path string) string {
	if !strings.HasPrefix(path, "/") {
		return "/"
	}
	i := strings.LastIndex(path, "/")
	if i <= 0 {
		return "/"
	}
	return path[:i]
}

// domainMatch implements RFC 6265 section 5.1.3 for an already lowercased,
// dot-free domain. IP addresses only match themselves.
func domainMatch(host, domain string) bool {
	host = strings.ToLower(host)
	return host == domain || domain != "" && net.ParseIP(host) == nil && strings.HasSuffix(host, "."+domain)
}

func originHost(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// cookieHeaders returns the Cookie header for u. Callers only pass URLs that
// the provider allowlists, so domain-scoped cookies never leave the listed
// origins inside the adapter's cookie_domain.
func cookieHeaders(cookies []StoredCookie, u *url.URL, now time.Time) string {
	_, origin, _ := canonicalURL(u.String())
	host := strings.ToLower(u.Hostname())
	jar, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: exactSuffix{}})
	entries := append([]StoredCookie(nil), cookies...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].CreatedAt.Before(entries[j].CreatedAt) })
	for _, e := range entries {
		if e.Domain == "" && e.Origin != origin || e.Domain != "" && !domainMatch(host, e.Domain) {
			continue
		}
		if !e.Cookie.Expires.IsZero() && !e.Cookie.Expires.After(now) {
			continue
		}
		c := e.Cookie
		c.MaxAge = 0
		c.Domain = ""
		jar.SetCookies(u, []*http.Cookie{&c})
	}
	req := &http.Request{Header: make(http.Header)}
	for _, c := range jar.Cookies(u) {
		req.AddCookie(c)
	}
	return req.Header.Get("Cookie")
}

func updateCookies(existing []StoredCookie, u *url.URL, incoming []*http.Cookie, now time.Time) ([]StoredCookie, int, int, error) {
	return updateCookiesIn(existing, u, incoming, now, "")
}

// updateCookiesIn applies Set-Cookie values received from u. A Domain
// attribute equal to cookieDomain keeps that scope; any other Domain is
// narrowed to the exact issuing origin.
func updateCookiesIn(existing []StoredCookie, u *url.URL, incoming []*http.Cookie, now time.Time, cookieDomain string) ([]StoredCookie, int, int, error) {
	_, origin, _ := canonicalURL(u.String())
	out := pruneExpired(existing, now)
	accepted := 0
	retained := 0
	host := strings.ToLower(u.Hostname())
	for _, raw := range incoming {
		c := *raw
		if c.Valid() != nil {
			continue
		}
		domain := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
		if domain != "" && domain != host && (net.ParseIP(host) != nil || !strings.HasSuffix(host, "."+domain)) {
			continue
		}
		scope := ""
		if domain != "" && domain == cookieDomain {
			scope = cookieDomain
		}
		var ok, kept bool
		out, ok, kept = placeCookie(out, u, origin, c, scope, now)
		if ok {
			accepted++
		}
		if kept {
			retained++
		}
	}
	if len(out) > 256 {
		return nil, 0, 0, invalid("A session may contain at most 256 cookies.")
	}
	return out, accepted, retained, nil
}

func pruneExpired(existing []StoredCookie, now time.Time) []StoredCookie {
	out := make([]StoredCookie, 0, len(existing))
	for _, e := range existing {
		if e.Cookie.Expires.IsZero() || e.Cookie.Expires.After(now) {
			out = append(out, e)
		}
	}
	return out
}

// placeCookie validates one cookie as set by u and stores it, replacing the
// cookie it supersedes. A scoped (domain) cookie also supersedes host-only
// copies of the same name and path inside its domain, so an imported
// host-only cookie cannot shadow its rotated replacement.
func placeCookie(out []StoredCookie, u *url.URL, origin string, c http.Cookie, scope string, now time.Time) ([]StoredCookie, bool, bool) {
	if c.Partitioned { // No browser partition context exists in a daemon.
		return out, false, false
	}
	if c.Secure && u.Scheme != "https" {
		return out, false, false
	}
	if strings.HasPrefix(c.Name, "__Secure-") && (!c.Secure || u.Scheme != "https") {
		return out, false, false
	}
	if strings.HasPrefix(c.Name, "__Host-") && (!c.Secure || u.Scheme != "https" || c.Domain != "" || scope != "" || c.Path != "/") {
		return out, false, false
	}
	c.Domain = ""
	if c.Valid() != nil {
		return out, false, false
	}
	if c.Path == "" || c.Path[0] != '/' {
		c.Path = defaultCookiePath(u.Path)
	}
	if c.MaxAge > 0 {
		seconds := int64(c.MaxAge)
		if seconds > int64(10*365*86400) {
			seconds = int64(10 * 365 * 86400)
		}
		c.Expires = now.Add(time.Duration(seconds) * time.Second)
	}
	remove := c.MaxAge < 0 || !c.Expires.IsZero() && !c.Expires.After(now)
	c.MaxAge = 0
	c.Raw = ""
	c.RawExpires = ""
	c.Unparsed = nil
	created := now
	replaced := false
	filtered := out[:0]
	for _, old := range out {
		same := old.Cookie.Name == c.Name && old.Cookie.Path == c.Path
		if scope == "" {
			same = same && old.Domain == "" && old.Origin == origin
		} else {
			same = same && (old.Domain == scope || old.Domain == "" && domainMatch(originHost(old.Origin), scope))
		}
		if same {
			if !replaced {
				created = old.CreatedAt
				replaced = true
			}
			continue
		}
		filtered = append(filtered, old)
	}
	out = filtered
	if remove {
		return out, true, false
	}
	return append(out, StoredCookie{Origin: origin, Cookie: c, CreatedAt: created, Domain: scope}), true, true
}

// withoutProtected drops Set-Cookie values for credential cookies that only a
// successful renewal may set. They are ignored, not rejected: a guest page
// issuing anonymous tokens is not a protocol failure of the real session.
func withoutProtected(cookies []*http.Cookie, protected map[string]bool) []*http.Cookie {
	if len(protected) == 0 {
		return cookies
	}
	out := cookies[:0:0]
	for _, c := range cookies {
		if !protected[c.Name] {
			out = append(out, c)
		}
	}
	return out
}

// importCookies stores structured cookies for the provider's origins. Cookies
// for domains outside every listed origin are skipped, so a whole-browser
// export can be imported without widening the allowlist.
func importCookies(p *Provider, existing []StoredCookie, origin *url.URL, list []ImportCookie, now time.Time) ([]StoredCookie, int, error) {
	out := pruneExpired(existing, now)
	skipped := 0
	type target struct {
		u     *url.URL
		scope string
	}
	for _, ic := range list {
		c := http.Cookie{Name: ic.Name, Value: ic.Value, Path: ic.Path, Secure: ic.Secure, HttpOnly: ic.HTTPOnly}
		if ic.Expires != nil {
			c.Expires = ic.Expires.UTC()
		}
		switch strings.ToLower(ic.SameSite) {
		case "":
		case "lax":
			c.SameSite = http.SameSiteLaxMode
		case "strict":
			c.SameSite = http.SameSiteStrictMode
		case "none":
			c.SameSite = http.SameSiteNoneMode
		default:
			return nil, 0, invalid("Cookie same_site must be lax, strict or none.")
		}
		domain := strings.ToLower(strings.Trim(strings.TrimSpace(ic.Domain), "."))
		var targets []target
		switch {
		case domain == "":
			if origin == nil {
				return nil, 0, invalid("Cookies without a domain need cookie_origin.")
			}
			scope := ""
			if !ic.HostOnly && p.cookieDomain != "" && domainMatch(origin.Hostname(), p.cookieDomain) {
				scope = p.cookieDomain
			}
			targets = append(targets, target{origin, scope})
		case !ic.HostOnly && domain == p.cookieDomain:
			// One scoped cookie; prefer an HTTPS origin as its issuer.
			var best *url.URL
			for _, o := range p.Origins {
				u, _ := url.Parse(o)
				if domainMatch(u.Hostname(), domain) && (best == nil || best.Scheme != "https" && u.Scheme == "https") {
					best = u
				}
			}
			c.Domain = domain
			targets = append(targets, target{best, domain})
		default:
			if !ic.HostOnly {
				// Keep the export's Domain so placeCookie rejects a __Host-
				// cookie that was really set for a parent domain.
				c.Domain = domain
			}
			for _, o := range p.Origins {
				u, _ := url.Parse(o)
				if h := strings.ToLower(u.Hostname()); h == domain || !ic.HostOnly && domainMatch(h, domain) {
					targets = append(targets, target{u, ""})
				}
			}
		}
		if len(targets) == 0 || targets[0].u == nil {
			skipped++
			continue
		}
		for _, t := range targets {
			_, o, _ := canonicalURL(t.u.String())
			var ok bool
			out, ok, _ = placeCookie(out, t.u, o, c, t.scope, now)
			if !ok {
				return nil, 0, invalid("One or more cookies are not valid for the provider origins they target.")
			}
		}
	}
	if len(out) > 256 {
		return nil, 0, invalid("A session may contain at most 256 cookies.")
	}
	return out, skipped, nil
}

func parseSetCookies(lines []string) ([]*http.Cookie, error) {
	out := make([]*http.Cookie, 0, len(lines))
	if len(lines) > 256 {
		return nil, invalid("Too many cookies.")
	}
	for _, line := range lines {
		c, err := http.ParseSetCookie(line)
		if err != nil {
			return nil, invalid("Invalid Set-Cookie value.")
		}
		if c.Partitioned {
			return nil, invalid("Partitioned browser cookies are not supported.")
		}
		out = append(out, c)
	}
	return out, nil
}

// parseSetCookiesPartial returns the cookies it can store and whether the
// response must be treated as a failed rotation. Providers may send partitioned
// (CHIPS) or non-standard cookies next to the credential rotation. Those are
// skipped, unless their name is in credentials: losing that replacement would
// leave a spent credential in use. A line that is not a name=value cookie at
// all always rejects, because it cannot be told apart from a lost credential.
func parseSetCookiesPartial(lines []string, credentials map[string]bool) ([]*http.Cookie, bool) {
	if len(lines) > 256 {
		return nil, true
	}
	out := make([]*http.Cookie, 0, len(lines))
	rejected := false
	for _, line := range lines {
		c, err := http.ParseSetCookie(line)
		if err != nil || c.Partitioned {
			name, _, hasValue := strings.Cut(line, "=")
			name = strings.TrimSpace(name)
			if !hasValue || name == "" || strings.ContainsAny(name, " \t;") || credentials[name] {
				rejected = true
			}
			continue
		}
		out = append(out, c)
	}
	return out, rejected
}

// parseRenewalCookies reads the Set-Cookie lines of a renewal response. The
// credentials are the adapter's protected cookies or, when it names none, every
// cookie the session holds.
func parseRenewalCookies(lines []string, stored []StoredCookie, protected map[string]bool) ([]*http.Cookie, bool) {
	if len(protected) > 0 {
		return parseSetCookiesPartial(lines, protected)
	}
	return parseSetCookiesPartial(lines, cookieNames(stored))
}

// parseResourceCookies reads the Set-Cookie lines of an ordinary response. Only
// renewal may replace protected cookies, so here they are ignored in any form
// and a guest page cannot overwrite the imported session's tokens.
func parseResourceCookies(lines []string, stored []StoredCookie, protected map[string]bool) ([]*http.Cookie, bool) {
	if len(protected) > 0 {
		cookies, rejected := parseSetCookiesPartial(lines, nil)
		return withoutProtected(cookies, protected), rejected
	}
	return parseSetCookiesPartial(lines, cookieNames(stored))
}

func cookieNames(stored []StoredCookie) map[string]bool {
	names := make(map[string]bool, len(stored))
	for _, c := range stored {
		names[c.Cookie.Name] = true
	}
	return names
}
