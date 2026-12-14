package ui

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/rivo/tview"
)

// typeLabel is the short, human name of a project type.
func typeLabel(t string) string {
	switch t {
	case infisical.ProjectCertManager:
		return "certificates"
	case infisical.ProjectPAM:
		return "pam"
	case infisical.ProjectKMS:
		return "kms"
	case infisical.ProjectSecretScanning:
		return "scanning"
	default:
		return "secrets"
	}
}

// until renders time left ("10d", "5h") or how long ago it passed ("-35d").
func until(t time.Time) string {
	if t.IsZero() {
		return "n/a"
	}
	d := time.Until(t)
	if d < 0 {
		return "-" + age(t)
	}
	return age(time.Now().Add(-d))
}

// certColor colors a certificate row by state.
func certColor(c infisical.Certificate) tcell.Color {
	switch {
	case c.Status == "revoked" || c.Status == "expired":
		return colErr
	case !c.NotAfter.IsZero() && time.Until(c.NotAfter) < 0:
		return colErr
	case !c.NotAfter.IsZero() && time.Until(c.NotAfter) < expiringWindow(c):
		return colWarn
	case c.Status == "renewed" || c.Status == "deleted":
		return colDim
	}
	return 0
}

// expiringWindow is 30 days, or the certificate's renew-before window if
// that is longer.
func expiringWindow(c infisical.Certificate) time.Duration {
	w := 30 * 24 * time.Hour
	if d := time.Duration(c.RenewBeforeDays) * 24 * time.Hour; d > w {
		w = d
	}
	return w
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// ---- certificates ----

// certFilter narrows the certificate list to one CA, profile or application.
type certFilter struct {
	caID, profID, appID string
	label               string // e.g. "ca:acme-root", shown in the title
}

func (f certFilter) match(c infisical.Certificate) bool {
	return (f.caID == "" || c.CAID == f.caID) && (f.profID == "" || c.ProfileID == f.profID) && (f.appID == "" || c.ApplicationID == f.appID)
}

type certsView struct {
	*tableView
	project infisical.Project
	filter  certFilter
	certs   map[string]infisical.Certificate
}

func newCertsView(a *App, p infisical.Project, f certFilter) *certsView {
	v := &certsView{tableView: newTableView(a, "certificates", "Certificates"), project: p, filter: f}
	scope := p.Name
	if f.label != "" {
		scope += " " + f.label
		v.name = f.label
	}
	v.t.setScope(scope)
	v.t.setColumns(column{name: "COMMON NAME", max: 40}, column{name: "STATUS"}, column{name: "EXPIRES", right: true},
		column{name: "NOT AFTER"}, column{name: "APPLICATION"}, column{name: "CA"}, column{name: "PROFILE"}, column{name: "KEY"},
		column{name: "SOURCE"}, column{name: "SANS", expand: 1, max: 40})
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Describe", v.describe),
		runeAct('d', "Describe", v.describe),
		runeAct('p', "Show PEM", func() { v.describeWith(true) }),
		runeAct('c', "Copy PEM", v.copyPEM),
		runeAct('a', "Applications", func() { a.push(newAppsView(a, v.project)) }),
		runeAct('C', "CAs", func() { a.push(newCAsView(a, v.project)) }),
		runeAct('o', "Profiles", func() { a.push(newProfilesView(a, v.project, "", "")) }),
		runeAct('l', "Alerts", func() { a.push(newAlertsView(a, v.project)) }),
	}
	v.onShow = func() {
		proj := v.project
		a.setScope(&proj, "", "")
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		certs, err := api.ListCertificates(ctx, v.project.ID)
		if err != nil {
			return nil, err
		}
		return func() { v.apply(certs) }, nil
	}
	return v
}

func (v *certsView) apply(certs []infisical.Certificate) {
	sort.SliceStable(certs, func(i, j int) bool { return certs[i].NotAfter.Before(certs[j].NotAfter) })
	v.certs = map[string]infisical.Certificate{}
	rows := make([]row, 0, len(certs))
	for _, c := range certs {
		if !v.filter.match(c) {
			continue
		}
		v.certs[c.ID] = c
		name := c.CommonName
		if name == "" {
			name = c.FriendlyName
		}
		notAfter := "n/a"
		if !c.NotAfter.IsZero() {
			notAfter = c.NotAfter.Local().Format("2006-01-02")
		}
		rows = append(rows, row{key: c.ID, color: certColor(c), cells: []string{
			dash(name), dash(c.Status), until(c.NotAfter), notAfter, dash(c.ApplicationName), dash(c.CAName), dash(c.ProfileName),
			dash(c.KeyAlgorithm), dash(c.Source), oneLine(c.AltNames, 0),
		}})
	}
	v.t.setRows(rows)
}

func (v *certsView) current() (infisical.Certificate, bool) {
	r, ok := v.t.selected()
	if !ok {
		return infisical.Certificate{}, false
	}
	c, ok := v.certs[r.key]
	return c, ok
}

func (v *certsView) describe() { v.describeWith(false) }

func (v *certsView) describeWith(pem bool) {
	if c, ok := v.current(); ok {
		v.a.push(newCertDescribeView(v.a, v.project, c, pem))
	}
}

func (v *certsView) copyPEM() {
	if c, ok := v.current(); ok {
		v.a.copyCertPEM(v.project, c)
	}
}

func (a *App) copyCertPEM(p infisical.Project, c infisical.Certificate) {
	var pem infisical.CertificatePEM
	a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		var err error
		pem, err = api.GetCertificatePEM(ctx, p.ID, c.ID)
		return nil, err
	}, func(err error) {
		if err == nil {
			a.copyToClipboard(dash(c.CommonName)+" certificate", joinPEM(pem))
		}
	})
}

func joinPEM(p infisical.CertificatePEM) string {
	out := strings.TrimSpace(p.Certificate)
	if ch := strings.TrimSpace(p.CertificateChain); ch != "" {
		out += "\n" + ch
	}
	return out + "\n"
}

// ---- certificate describe ----

type certDescribeView struct {
	*infoView
	project infisical.Project
	cert    infisical.Certificate
	pem     *infisical.CertificatePEM
	showPEM bool
}

func newCertDescribeView(a *App, p infisical.Project, c infisical.Certificate, showPEM bool) *certDescribeView {
	v := &certDescribeView{project: p, cert: c, showPEM: showPEM}
	v.infoView = newInfoView(a, "describe", fmt.Sprintf("%sDescribe%s(%s)", tag(colTitle), tag(colTitleScope), tview.Escape(dash(c.CommonName))))
	v.render = v.text
	v.acts = []action{
		runeAct('p', "Toggle PEM", func() {
			v.showPEM = !v.showPEM
			if v.showPEM && v.pem == nil {
				v.loadPEM()
			}
			v.refresh()
		}),
		runeAct('c', "Copy PEM", func() { a.copyCertPEM(p, v.cert) }),
	}
	v.load = func() {
		// The list item lacks some details (subject, fingerprints on older
		// servers); fetch the full record.
		var full infisical.Certificate
		a.load(func(ctx context.Context, api infisical.API) (func(), error) {
			var err error
			full, err = api.GetCertificate(ctx, p.ID, c.ID)
			return nil, err
		}, func(err error) {
			if err == nil {
				if full.CAName == "" {
					full.CAName = v.cert.CAName
				}
				if full.ProfileName == "" {
					full.ProfileName = v.cert.ProfileName
				}
				v.cert = full
				v.refresh()
			}
		})
		if v.showPEM {
			v.loadPEM()
		}
	}
	return v
}

func (v *certDescribeView) loadPEM() {
	var pem infisical.CertificatePEM
	v.a.load(func(ctx context.Context, api infisical.API) (func(), error) {
		var err error
		pem, err = api.GetCertificatePEM(ctx, v.project.ID, v.cert.ID)
		return nil, err
	}, func(err error) {
		if err == nil {
			v.pem = &pem
			v.refresh()
		}
	})
}

func (v *certDescribeView) text() string {
	c := v.cert
	f := newFields()
	f.add("Common name", dash(c.CommonName))
	if c.FriendlyName != "" && c.FriendlyName != c.CommonName {
		f.add("Friendly name", c.FriendlyName)
	}
	status := dash(c.Status)
	if col := certColor(c); col != 0 {
		f.addColored("Status", status, col)
	} else {
		f.add("Status", status)
	}
	f.add("Not before", fmtTime(c.NotBefore))
	f.addColored("Not after", fmtTime(c.NotAfter)+"  ("+until(c.NotAfter)+")", pickColor(certColor(c), colInfoValue))
	if !c.RevokedAt.IsZero() {
		f.addColored("Revoked", fmtTime(c.RevokedAt), colErr)
	}
	f.add("Serial", dash(c.SerialNumber))
	f.add("SANs", dash(c.AltNames))
	subj := []string{}
	for _, s := range [][2]string{{"O", c.SubjectOrg}, {"OU", c.SubjectOU}, {"L", c.SubjectLocality}, {"ST", c.SubjectState}, {"C", c.SubjectCountry}} {
		if s[1] != "" {
			subj = append(subj, s[0]+"="+s[1])
		}
	}
	if len(subj) > 0 {
		f.add("Subject", strings.Join(subj, ", "))
	}
	f.add("Issuing CA", dash(c.CAName))
	f.add("Profile", dash(c.ProfileName))
	if c.ApplicationName != "" {
		f.add("Application", c.ApplicationName)
	}
	f.add("Key", dash(c.KeyAlgorithm))
	f.add("Signature", dash(c.SignatureAlgorithm))
	f.add("Key usages", dash(strings.Join(c.KeyUsages, ", ")))
	f.add("Ext key usages", dash(strings.Join(c.ExtendedKeyUsages, ", ")))
	if c.IsCA {
		f.add("CA", "yes")
	}
	f.add("Source", dash(c.Source))
	f.add("Enrollment", dash(c.EnrollmentType))
	pk := "not stored in Infisical"
	if c.HasPrivateKey {
		pk = "stored in Infisical (infi9 never reads it)"
	}
	f.add("Private key", pk)
	if c.RenewBeforeDays > 0 {
		f.add("Auto-renew", fmt.Sprintf("%d days before expiry", c.RenewBeforeDays))
	}
	if c.RenewalError != "" {
		f.addColored("Renewal error", c.RenewalError, colErr)
	}
	f.add("SHA-256", dash(c.SHA256()))
	f.add("ID", c.ID)
	if v.showPEM {
		f.section("Certificate (PEM)")
		if v.pem == nil {
			f.raw(tag(colDim) + "loading…")
		} else {
			f.raw(tag(colOK) + tview.Escape(strings.TrimRight(joinPEM(*v.pem), "\n")))
		}
	} else {
		f.raw("\n" + tag(colDim) + "p: show the certificate PEM and chain   c: copy it")
	}
	return f.String()
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "n/a"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func pickColor(c, def tcell.Color) tcell.Color {
	if c == 0 {
		return def
	}
	return c
}

// ---- CAs ----

func newCAsView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "cas", "CAs")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "NAME"}, column{name: "TYPE"}, column{name: "STATUS"}, column{name: "COMMON NAME", expand: 1, max: 40},
		column{name: "KEY"}, column{name: "EXPIRES", right: true}, column{name: "NOT AFTER"})
	cas := map[string]infisical.CA{}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Certificates", func() {
		if r, ok := v.t.selected(); ok {
			ca := cas[r.key]
			a.push(newCertsView(a, p, certFilter{caID: ca.ID, label: "ca:" + ca.Name}))
		}
	})}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListCAs(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			rows := make([]row, 0, len(list))
			for _, c := range list {
				cas[c.ID] = c
				var color tcell.Color
				switch {
				case c.Status != "" && c.Status != "active":
					color = colDim
				case !c.NotAfter.IsZero() && time.Until(c.NotAfter) < 0:
					color = colErr
				case !c.NotAfter.IsZero() && time.Until(c.NotAfter) < 90*24*time.Hour:
					color = colWarn
				}
				notAfter := "n/a"
				if !c.NotAfter.IsZero() {
					notAfter = c.NotAfter.Local().Format("2006-01-02")
				}
				name := c.Name
				if name == "" {
					name = c.FriendlyName
				}
				rows = append(rows, row{key: c.ID, color: color, cells: []string{
					dash(name), dash(c.Type), dash(c.Status), dash(c.CommonName), dash(c.KeyAlgorithm), until(c.NotAfter), notAfter,
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- profiles ----

// newProfilesView lists profiles, optionally only those attached to an
// application (appID, with appName for the title).
func newProfilesView(a *App, p infisical.Project, appID, appName string) *tableView {
	v := newTableView(a, "profiles", "Profiles")
	scope := p.Name
	if appName != "" {
		scope += " app:" + appName
	}
	v.t.setScope(scope)
	v.t.setColumns(column{name: "SLUG"}, column{name: "ENROLLMENT"}, column{name: "CA"}, column{name: "ACTIVE", right: true},
		column{name: "EXPIRING", right: true}, column{name: "EXPIRED", right: true}, column{name: "REVOKED", right: true},
		column{name: "DESCRIPTION", expand: 1, max: 50}, column{name: "AGE", right: true})
	profiles := map[string]infisical.CertProfile{}
	v.acts = []action{keyAct(tcell.KeyEnter, "enter", "Certificates", func() {
		if r, ok := v.t.selected(); ok {
			pr := profiles[r.key]
			a.push(newCertsView(a, p, certFilter{profID: pr.ID, label: "profile:" + pr.Slug}))
		}
	})}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListCertProfiles(ctx, p.ID, appID)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return list[i].Slug < list[j].Slug })
			rows := make([]row, 0, len(list))
			for _, pr := range list {
				profiles[pr.ID] = pr
				ca := "-"
				if pr.CertificateAuthority != nil {
					ca = dash(pr.CertificateAuthority.Name)
				}
				m := infisical.CertProfileMetrics{}
				if pr.Metrics != nil {
					m = *pr.Metrics
				}
				var color tcell.Color
				if m.Expiring > 0 {
					color = colWarn
				}
				rows = append(rows, row{key: pr.ID, color: color, cells: []string{
					pr.Slug, dash(pr.EnrollmentType), ca, strconv.Itoa(m.Active), strconv.Itoa(m.Expiring),
					strconv.Itoa(m.Expired), strconv.Itoa(m.Revoked), oneLine(pr.Description, 0), age(pr.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

// ---- alerts ----

func newAlertsView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "alerts", "Alerts")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "NAME"}, column{name: "EVENT"}, column{name: "BEFORE"}, column{name: "ENABLED"},
		column{name: "CHANNELS"}, column{name: "LAST RUN"}, column{name: "DESCRIPTION", expand: 1, max: 50})
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListCertAlerts(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
			rows := make([]row, 0, len(list))
			for _, al := range list {
				var chans []string
				for _, ch := range al.Channels {
					chans = append(chans, ch.ChannelType)
				}
				last := "never"
				var color tcell.Color
				if al.LastRun != nil && !al.LastRun.Timestamp.IsZero() {
					last = al.LastRun.Status + " " + age(al.LastRun.Timestamp) + " ago"
					if al.LastRun.Status == "failed" {
						color = colErr
					}
				}
				if !al.Enabled {
					color = colDim
				}
				rows = append(rows, row{key: al.ID, color: color, cells: []string{
					al.Name, dash(al.EventType), dash(al.AlertBefore), yesNo(al.Enabled), dash(strings.Join(chans, ",")), last, oneLine(al.Description, 0),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// ---- applications ----

func newAppsView(a *App, p infisical.Project) *tableView {
	v := newTableView(a, "applications", "Applications")
	v.t.setScope(p.Name)
	v.t.setColumns(column{name: "NAME"}, column{name: "CERTS", right: true}, column{name: "PROFILES", right: true},
		column{name: "MEMBERS", right: true}, column{name: "YOU"}, column{name: "DESCRIPTION", expand: 1, max: 60},
		column{name: "AGE", right: true})
	apps := map[string]infisical.CertApplication{}
	current := func() (infisical.CertApplication, bool) {
		r, ok := v.t.selected()
		if !ok {
			return infisical.CertApplication{}, false
		}
		app, ok := apps[r.key]
		return app, ok
	}
	v.acts = []action{
		keyAct(tcell.KeyEnter, "enter", "Certificates", func() {
			if app, ok := current(); ok {
				a.push(newCertsView(a, p, certFilter{appID: app.ID, label: "app:" + app.Name}))
			}
		}),
		runeAct('o', "Profiles", func() {
			if app, ok := current(); ok {
				a.push(newProfilesView(a, p, app.ID, app.Name))
			}
		}),
	}
	v.fetch = func(ctx context.Context, api infisical.API) (func(), error) {
		list, err := api.ListCertApplications(ctx, p.ID)
		if err != nil {
			return nil, err
		}
		return func() {
			sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
			rows := make([]row, 0, len(list))
			for _, app := range list {
				apps[app.ID] = app
				you := "-"
				var color tcell.Color
				if app.IsMember {
					you = "member"
				} else {
					color = colDim
				}
				rows = append(rows, row{key: app.ID, color: color, cells: []string{
					app.Name, strconv.Itoa(app.CertificateCount), strconv.Itoa(app.ProfileCount), strconv.Itoa(app.MemberCount),
					you, oneLine(app.Description, 0), age(app.CreatedAt),
				}})
			}
			v.t.setRows(rows)
		}, nil
	}
	return v
}
