package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// domainInfo is what registration data (RDAP) and routing data (Team Cymru)
// say about a domain. Zero fields are unknown.
type domainInfo struct {
	Created   time.Time `json:"created,omitzero"`
	Expires   time.Time `json:"expires,omitzero"`
	Registrar string    `json:"registrar,omitempty"`
	ASN       string    `json:"asn,omitempty"` // "AS13335 CLOUDFLARENET, US"
	Checked   time.Time `json:"checked"`
}

// newlyRegistered is the age under which a lookalike counts as freshly
// registered: most phishing domains are used within days of registration.
const newlyRegistered = 30 * 24 * time.Hour

// infoRefresh is how long cached registration data is trusted.
const infoRefresh = 7 * 24 * time.Hour

// rdapDomain fetches registration and expiry dates and the registrar from
// RDAP. base is a bootstrap service such as https://rdap.org, which
// redirects to the registry that holds the domain.
func rdapDomain(ctx context.Context, client *http.Client, base, domain string) (domainInfo, error) {
	var doc struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Entities []struct {
			Roles []string          `json:"roles"`
			VCard []json.RawMessage `json:"vcardArray"`
		} `json:"entities"`
	}
	rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := fetchJSON(rctx, client, http.MethodGet, strings.TrimSuffix(base, "/")+"/domain/"+domain,
		nil, map[string]string{"Accept": "application/rdap+json"}, &doc); err != nil {
		return domainInfo{}, fmt.Errorf("rdap %s: %w", domain, err)
	}
	var info domainInfo
	for _, e := range doc.Events {
		t, err := time.Parse(time.RFC3339, e.Date)
		if err != nil {
			continue
		}
		switch e.Action {
		case "registration":
			info.Created = t
		case "expiration":
			info.Expires = t
		}
	}
	for _, e := range doc.Entities {
		for _, r := range e.Roles {
			if r == "registrar" && len(e.VCard) == 2 {
				info.Registrar = vcardFN(e.VCard[1])
			}
		}
	}
	return info, nil
}

// vcardFN pulls the "fn" (formatted name) out of a jCard property list.
func vcardFN(raw json.RawMessage) string {
	var props [][]json.RawMessage
	if json.Unmarshal(raw, &props) != nil {
		return ""
	}
	for _, p := range props {
		var name, val string
		if len(p) == 4 && json.Unmarshal(p[0], &name) == nil && name == "fn" &&
			json.Unmarshal(p[3], &val) == nil {
			return val
		}
	}
	return ""
}

// originASN maps an IPv4 address to its announcing network through Team
// Cymru's DNS service: "4.3.2.1.origin.asn.cymru.com" then "AS<n>.asn.cymru.com".
func originASN(ctx context.Context, rv *resolver, ip string) (string, error) {
	p := net.ParseIP(ip).To4()
	if p == nil {
		return "", errors.New("not an IPv4 address")
	}
	rev := fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", p[3], p[2], p[1], p[0])
	recs, err := rv.txt(ctx, rev)
	if err != nil || len(recs) == 0 {
		return "", fmt.Errorf("asn origin %s: %v", ip, err)
	}
	asn := strings.TrimSpace(strings.SplitN(recs[0], "|", 2)[0])
	if f := strings.Fields(asn); len(f) > 0 {
		asn = f[0] // multi-origin prefixes list several ASNs
	}
	if asn == "" {
		return "", fmt.Errorf("asn origin %s: empty answer", ip)
	}
	name := ""
	if recs, err := rv.txt(ctx, "AS"+asn+".asn.cymru.com"); err == nil && len(recs) > 0 {
		if parts := strings.Split(recs[0], "|"); len(parts) == 5 {
			name = strings.TrimSpace(parts[4])
		}
	}
	return strings.TrimSpace("AS" + asn + " " + name), nil
}

// cachedDomainInfo returns registration and hosting data for domain, from
// state when checked within infoRefresh, else looked up and stored.
func cachedDomainInfo(ctx context.Context, st State, client *http.Client, rv *resolver,
	rdapBase, domain, ip string, now time.Time) (domainInfo, bool) {
	key := "info:" + domain
	if v, ok := st.Get(key); ok {
		var info domainInfo
		if json.Unmarshal([]byte(v), &info) == nil && now.Sub(info.Checked) < infoRefresh {
			return info, true
		}
	}
	info, rerr := rdapDomain(ctx, client, rdapBase, domain)
	if ip != "" && rv != nil {
		if asn, err := originASN(ctx, rv, ip); err == nil {
			info.ASN = asn
		}
	}
	if rerr != nil && info.ASN == "" {
		return domainInfo{}, false
	}
	info.Checked = now
	b, _ := json.Marshal(info)
	_ = st.Set(key, string(b))
	return info, true
}

// describe renders info for a finding excerpt; age is relative to now.
func (info domainInfo) describe(now time.Time) string {
	var parts []string
	if !info.Created.IsZero() {
		days := int(now.Sub(info.Created).Hours() / 24)
		s := fmt.Sprintf("registered %s (%d days ago)", info.Created.Format("2006-01-02"), days)
		if info.Registrar != "" {
			s += " via " + info.Registrar
		}
		parts = append(parts, s)
	} else if info.Registrar != "" {
		parts = append(parts, "registrar "+info.Registrar)
	}
	if info.ASN != "" {
		parts = append(parts, "hosted on "+info.ASN)
	}
	if len(parts) == 0 {
		return ""
	}
	s := strings.Join(parts, "; ")
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// isNew reports a registration inside the newly-registered window.
func (info domainInfo) isNew(now time.Time) bool {
	return !info.Created.IsZero() && now.Sub(info.Created) < newlyRegistered
}

// raiseSeverity moves a severity up one level.
func raiseSeverity(sev string) string {
	switch sev {
	case "info":
		return "warn"
	default:
		return "critical"
	}
}
