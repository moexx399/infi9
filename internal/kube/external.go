package kube

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// infisicalACME matches the ACME directory URLs served by Infisical PKI:
// /api/v1/cert-manager/acme/profiles/<id>/directory and
// /api/v1/cert-manager/acme/applications/<app>/profiles/<id>/directory
// (older servers used /api/v1/pki/acme/...).
var infisicalACME = regexp.MustCompile(`/api/v\d+/(cert-manager|pki)/acme/(applications/([^/]+)/)?profiles/([^/]+)/directory/?$`)

// esoAuthMethods maps the ESO Infisical provider's auth keys to the names
// Infisical uses.
var esoAuthMethods = []struct{ key, name string }{
	{"universalAuthCredentials", "universal-auth"},
	{"kubernetesAuthCredentials", "kubernetes-auth"},
	{"awsAuthCredentials", "aws-iam"},
	{"azureAuthCredentials", "azure-auth"},
	{"gcpIdTokenAuthCredentials", "gcp-id-token"},
	{"gcpIamAuthCredentials", "gcp-iam"},
	{"jwtAuthCredentials", "jwt-auth"},
	{"ldapAuthCredentials", "ldap-auth"},
	{"ociAuthCredentials", "oci-auth"},
	{"tokenAuthCredentials", "token-auth"},
}

func labelsOf(o obj) map[string]string {
	raw, _ := o["labels"].(map[string]any)
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		out[k], _ = v.(string)
	}
	return out
}

// storeRef turns an ESO secretStoreRef into a Ref. A namespaced
// SecretStore lives in ns; ns is "" for cluster-wide resources, where any
// namespace's store of that name matches.
func storeRef(ref obj, ns string) (Ref, bool) {
	name := s(ref, "name")
	sel := map[string]string{}
	for k, v := range m(ref, "labelSelector", "matchLabels") {
		sel[k], _ = v.(string)
	}
	if name == "" && len(sel) == 0 {
		return Ref{}, false
	}
	kind := s(ref, "kind")
	switch kind {
	case "", "SecretStore":
		return Ref{Kind: "SecretStore." + GroupESO, Namespace: ns, Name: name, Selector: sel}, true
	case "ClusterSecretStore":
		return Ref{Kind: "ClusterSecretStore." + GroupESO, Name: name, Selector: sel}, true
	}
	return Ref{}, false // generators and other kinds are not stores
}

func esoRefresh(spec obj, refreshOf func(string) time.Duration) time.Duration {
	switch s(spec, "refreshPolicy") {
	case "CreatedOnce", "OnChange":
		return 0
	}
	v, ok := spec["refreshInterval"].(string)
	if !ok {
		return time.Hour // ESO's default
	}
	return refreshOf(v)
}

// parseExternal fills the External Secrets / cert-manager specific fields.
func parseExternal(k Kind, it obj, r *Resource, spec, status obj, refreshOf func(string) time.Duration) {
	r.Labels = labelsOf(m(it, "metadata"))
	switch k.ID() {
	case "SecretStore." + GroupESO, "ClusterSecretStore." + GroupESO:
		inf := m(spec, "provider", "infisical")
		if len(inf) == 0 {
			r.Foreign = true
			return
		}
		sc := m(inf, "secretsScope")
		r.Sources = []Source{{ProjectSlug: s(sc, "projectSlug"), Env: s(sc, "environmentSlug"), Path: or(s(sc, "secretsPath"), "/"), Recursive: b(sc, "recursive")}}
		r.Address = or(s(inf, "hostAPI"), "https://app.infisical.com/api")
		auth := m(inf, "auth")
		for _, a := range esoAuthMethods {
			if len(m(auth, a.key)) > 0 {
				r.Auth = a.name
				break
			}
		}
		if org := s(sc, "organizationSlug"); org != "" {
			r.Detail = "org " + org
		}
	case "ExternalSecret." + GroupESO:
		esSpec(spec, r.Namespace, r)
		target := or(s(m(spec, "target"), "name"), r.Name)
		r.Targets = []string{"Secret " + r.Namespace + "/" + target}
		r.Refresh = esoRefresh(spec, refreshOf)
		r.LastSync = ts(s(status, "refreshTime"))
	case "ClusterExternalSecret." + GroupESO:
		es := m(spec, "externalSecretSpec")
		esSpec(es, "", r)
		name := or(s(spec, "externalSecretName"), r.Name)
		var nss []string
		for _, n := range arrAny(status, "provisionedNamespaces") {
			nss = append(nss, n)
		}
		r.Targets = []string{fmt.Sprintf("ExternalSecret %s in %d namespace(s)", name, len(nss))}
		if len(nss) > 0 {
			r.Targets = append(r.Targets, "  "+strings.Join(nss, ", "))
		}
		r.Refresh = esoRefresh(es, refreshOf)
		if fails := arr(status, "failedNamespaces"); len(fails) > 0 {
			var parts []string
			for _, f := range fails {
				parts = append(parts, s(f, "namespace")+": "+s(f, "reason"))
			}
			// The Ready condition is True even with failed namespaces.
			r.Conds = append(r.Conds, Condition{Type: "NamespacesFailed", Status: "False", Message: strings.Join(parts, "; ")})
		}
	case "PushSecret." + GroupESO:
		for _, ref := range arr(spec, "secretStoreRefs") {
			if rf, ok := storeRef(ref, r.Namespace); ok {
				r.Uses = append(r.Uses, rf)
			}
		}
		for _, d := range arr(spec, "dataTo") {
			if rf, ok := storeRef(m(d, "storeRef"), r.Namespace); ok {
				r.Uses = append(r.Uses, rf)
			}
		}
		sel := m(spec, "selector")
		switch {
		case s(m(sel, "secret"), "name") != "":
			r.Targets = []string{"from Secret " + r.Namespace + "/" + s(m(sel, "secret"), "name")}
		case len(m(sel, "generatorRef")) > 0:
			g := m(sel, "generatorRef")
			r.Targets = []string{"from generator " + s(g, "kind") + " " + s(g, "name")}
		case len(m(sel, "secret", "selector")) > 0:
			r.Targets = []string{"from Secrets matching a label selector"}
		}
		for _, d := range arr(spec, "data") {
			if k := s(m(d, "match", "remoteRef"), "remoteKey"); k != "" {
				r.Keys = append(r.Keys, k)
			}
		}
		r.Refresh = esoRefresh(spec, refreshOf)
		r.LastSync = ts(s(status, "refreshTime"))
		for _, perStore := range m(status, "syncedPushSecrets") {
			if keys, ok := perStore.(map[string]any); ok {
				r.Managed += len(keys)
			}
		}
	case "Issuer." + GroupPKIIssuer, "ClusterIssuer." + GroupPKIIssuer:
		r.Address = s(spec, "url")
		r.Detail = fmt.Sprintf("application %s, profile %s", or(s(spec, "application"), "?"), or(s(spec, "profile"), "?"))
		r.Auth = s(m(spec, "authentication"), "method")
	case "Issuer." + GroupCertManager, "ClusterIssuer." + GroupCertManager:
		server := s(m(spec, "acme"), "server")
		mt := infisicalACME.FindStringSubmatch(server)
		if mt == nil {
			r.Foreign = true
			return
		}
		r.Address = server
		if u, err := url.Parse(server); err == nil {
			r.Address = u.Scheme + "://" + u.Host
		}
		r.Detail = "ACME profile " + mt[4]
		if mt[3] != "" {
			r.Detail = "ACME application " + mt[3] + ", profile " + mt[4]
		}
		if len(m(spec, "acme", "externalAccountBinding")) > 0 {
			r.Auth = "ACME EAB " + s(m(spec, "acme", "externalAccountBinding"), "keyID")
		}
	case "Certificate." + GroupCertManager:
		ref := m(spec, "issuerRef")
		group := or(s(ref, "group"), GroupCertManager)
		kind := or(s(ref, "kind"), "Issuer")
		ns := r.Namespace
		if kind == "ClusterIssuer" {
			ns = ""
		}
		if s(ref, "name") != "" && (group == GroupCertManager || group == GroupPKIIssuer) {
			r.Uses = []Ref{{Kind: kind + "." + group, Namespace: ns, Name: s(ref, "name")}}
		}
		if sec := s(spec, "secretName"); sec != "" {
			r.Targets = []string{"Secret " + r.Namespace + "/" + sec}
		}
		c := &Cert{CommonName: s(spec, "commonName"), NotBefore: ts(s(status, "notBefore")), NotAfter: ts(s(status, "notAfter")), Renewal: ts(s(status, "renewalTime"))}
		c.DNSNames = arrAny(spec, "dnsNames")
		r.Cert = c
		r.LastSync = c.NotBefore
	}
}

// esSpec reads an ExternalSecret spec's store references and remote keys.
func esSpec(spec obj, ns string, r *Resource) {
	if rf, ok := storeRef(m(spec, "secretStoreRef"), ns); ok {
		r.Uses = append(r.Uses, rf)
	}
	for _, d := range arr(spec, "data") {
		if rf, ok := storeRef(m(d, "sourceRef", "storeRef"), ns); ok {
			r.Uses = append(r.Uses, rf)
		}
		if k := s(m(d, "remoteRef"), "key"); k != "" {
			r.Keys = append(r.Keys, k)
		}
	}
	for _, d := range arr(spec, "dataFrom") {
		if rf, ok := storeRef(m(d, "sourceRef", "storeRef"), ns); ok {
			r.Uses = append(r.Uses, rf)
		}
		switch {
		case s(m(d, "extract"), "key") != "":
			r.Keys = append(r.Keys, "extract "+s(m(d, "extract"), "key"))
		case len(m(d, "find")) > 0:
			f := m(d, "find")
			r.Keys = append(r.Keys, "find "+strings.TrimSpace(s(f, "path")+" "+s(m(f, "name"), "regexp")))
		}
	}
	// A data entry without its own sourceRef uses the spec's store, so
	// only the first reference is implied; dedupe the rest.
	r.Uses = dedupeRefs(r.Uses)
}

func dedupeRefs(in []Ref) []Ref {
	seen := map[string]bool{}
	var out []Ref
	for _, r := range in {
		if k := r.String(); !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

func arrAny(o obj, key string) []string {
	list, _ := o[key].([]any)
	var out []string
	for _, x := range list {
		if v, ok := x.(string); ok {
			out = append(out, v)
		}
	}
	return out
}

// certHealth judges a Certificate on its validity window, on top of its
// Ready condition.
func certHealth(r *Resource, now time.Time) {
	c := r.Cert
	// cert-manager prefixes every failure with the same sentence.
	r.Message = strings.TrimPrefix(r.Message, "The certificate request has failed to complete and will be retried: ")
	switch {
	case !c.NotAfter.IsZero() && c.NotAfter.Before(now):
		r.Health, r.Status, r.Message = Failing, "expired", "expired "+now.Sub(c.NotAfter).Round(time.Hour).String()+" ago"
		if m := r.condMessage(false); m != "" {
			r.Message += "; " + m
		}
	case r.Health == Healthy && !c.Renewal.IsZero() && now.Sub(c.Renewal) > time.Hour:
		r.Health, r.Status = Pending, "renewal overdue"
		r.Message = fmt.Sprintf("renewal was due %s ago; expires %s", now.Sub(c.Renewal).Round(time.Minute), c.NotAfter.Format("2006-01-02 15:04"))
	case r.Health == Healthy:
		r.Status = "valid"
		if !c.NotAfter.IsZero() {
			r.Message = "valid until " + c.NotAfter.Format("2006-01-02 15:04")
			if !c.Renewal.IsZero() {
				r.Message += ", renews " + c.Renewal.Format("2006-01-02 15:04")
			}
		}
	}
	if r.Health == Pending && r.Status == "pending" {
		for _, cd := range r.Conds {
			if cd.Type == "Issuing" && cd.Status == "True" {
				r.Status, r.Message = "issuing", cd.Message
			}
		}
	}
}

// condMessage returns the message of the first failed (or any) condition.
func (r Resource) condMessage(any bool) string {
	for _, c := range r.Conds {
		if (any || ConditionFailed(r.Kind, c)) && c.Message != "" {
			return c.Message
		}
	}
	return ""
}

// link keeps the stores and issuers that point at Infisical, and the
// External Secrets / cert-manager resources that use them, copying the
// Infisical side (project scope, host, issuer details) onto the users.
// Operator resources pass through unchanged.
func link(all []Resource) []Resource {
	roots := map[string][]*Resource{} // Kind ID -> Infisical stores/issuers
	for i := range all {
		r := &all[i]
		if r.Kind.APIGroup() != Group && r.Kind.Infra() && !r.Foreign {
			roots[r.Kind.ID()] = append(roots[r.Kind.ID()], r)
		}
	}
	match := func(ref Ref) []*Resource {
		var out []*Resource
		for _, root := range roots[ref.Kind] {
			if ref.Namespace != "" && root.Namespace != ref.Namespace {
				continue
			}
			if ref.Name != "" {
				if root.Name == ref.Name {
					out = append(out, root)
				}
				continue
			}
			ok := len(ref.Selector) > 0
			for k, v := range ref.Selector {
				ok = ok && root.Labels[k] == v
			}
			if ok {
				out = append(out, root)
			}
		}
		return out
	}
	out := make([]Resource, 0, len(all))
	for _, r := range all {
		switch {
		case r.Kind.APIGroup() == Group:
			out = append(out, r)
			continue
		case r.Foreign:
			continue
		case r.Kind.Infra():
			out = append(out, r)
			continue
		}
		var used []*Resource
		seen := map[*Resource]bool{}
		for _, ref := range r.Uses {
			for _, root := range match(ref) {
				if !seen[root] {
					seen[root] = true
					used = append(used, root)
				}
			}
		}
		if len(used) == 0 {
			continue // reads from another provider or issuer
		}
		srcSeen := map[string]bool{}
		for _, root := range used {
			r.Via = append(r.Via, root.Kind.Short+" "+root.Ref())
			for _, src := range root.Sources {
				if k := src.String(); !srcSeen[k] {
					srcSeen[k] = true
					r.Sources = append(r.Sources, src)
				}
			}
			if r.Address == "" {
				r.Address = root.Address
			}
			if r.Detail == "" {
				r.Detail = root.Detail
			}
			if r.Auth == "" {
				r.Auth = root.Auth
			}
		}
		sort.Strings(r.Via)
		out = append(out, r)
	}
	return out
}
