package kube

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"time"
)

// Fake serves fixed lists per kind (tests and --demo).
type Fake struct {
	Ctx     string
	Pods    []map[string]any // pod objects, filtered by namespace in ListPods
	PodsErr error
	Lists   map[string][]map[string]any // by Kind.ID()
	Missing map[string]bool             // by Kind.ID()
	Err     error
	calls   atomic.Int32
}

// Calls returns how many lists were served (safe for concurrent use).
func (f *Fake) Calls() int { return int(f.calls.Load()) }

// Context implements Lister.
func (f *Fake) Context() string { return f.Ctx }

// List implements Lister.
func (f *Fake) List(_ context.Context, k Kind) ([]byte, error) {
	f.calls.Add(1)
	if f.Err != nil {
		return nil, f.Err
	}
	if f.Missing[k.ID()] {
		return nil, ErrNotInstalled
	}
	items := f.Lists[k.ID()]
	if items == nil {
		items = []map[string]any{}
	}
	return json.Marshal(map[string]any{"items": items})
}

// ListPods implements PodLister.
func (f *Fake) ListPods(_ context.Context, namespace string) ([]byte, error) {
	f.calls.Add(1)
	if f.PodsErr != nil {
		return nil, f.PodsErr
	}
	items := []map[string]any{}
	for _, p := range f.Pods {
		if md, _ := p["metadata"].(map[string]any); namespace == "" || md["namespace"] == namespace {
			items = append(items, p)
		}
	}
	return json.Marshal(map[string]any{"items": items})
}

// NewDemo returns a cluster matching infisical.NewDemo's projects.
func NewDemo(now time.Time) *Fake {
	t := func(d time.Duration) string { return now.Add(d).UTC().Format(time.RFC3339) }
	meta := func(ns, name string, age time.Duration) map[string]any {
		return map[string]any{"namespace": ns, "name": name, "creationTimestamp": t(-age), "generation": 2}
	}
	cond := func(typ, status, msg string, at time.Duration) map[string]any {
		return map[string]any{"type": Group + "/" + typ, "status": status, "reason": map[string]string{"True": "OK", "False": "Error"}[status], "message": msg, "lastTransitionTime": t(at)}
	}
	day := 24 * time.Hour
	ok := func(at time.Duration, auth, affected string) []any {
		c := []any{cond("LastReconcileStatus", "True", "Reconciliation successful", -40*day), cond("LastSuccessfulReconcileAt", "True", t(at), -40*day), cond("LastReconcileAuthMethod", "True", auth, -40*day)}
		if affected != "" {
			c = append(c, cond("LastReconcileAffectedDeployments", "True", affected, at))
		}
		return c
	}
	status := func(conds []any, extra map[string]any) map[string]any {
		s := map[string]any{"observedGeneration": 2, "error": false, "conditions": conds}
		for k, v := range extra {
			s[k] = v
		}
		return s
	}
	authRef := func(ns string) map[string]any { return map[string]any{"name": "infisical-auth", "namespace": ns} }
	return &Fake{
		Ctx:     "prod-eks",
		Pods:    demoPods(),
		Missing: map[string]bool{"InfisicalDynamicSecret": true},
		Lists: map[string][]map[string]any{
			"InfisicalStaticSecret": {
				{"metadata": meta("api", "api-gateway-env", 60*day), "spec": map[string]any{
					"infisicalAuthRef": authRef("api"), "syncOptions": map[string]any{"refreshInterval": "1m"},
					"sources": []any{map[string]any{"projectSlug": "api-gateway", "environmentSlug": "prod", "secretPath": "/"}},
					"targets": []any{map[string]any{"name": "api-gateway-env", "namespace": "api", "kind": "Secret", "creationPolicy": "Owner"}}},
					"status": status(ok(-40*time.Second, "universal-auth", "2 deployment(s): api/gateway, api/worker"), nil)},
				{"metadata": meta("api", "api-gateway-backend", 30*day), "spec": map[string]any{
					"infisicalAuthRef": authRef("api"), "syncOptions": map[string]any{"refreshInterval": "5m", "instantUpdates": true},
					"sources": []any{map[string]any{"projectId": "p-api", "environmentSlug": "prod", "secretPath": "/backend", "recursive": true}},
					"targets": []any{map[string]any{"name": "backend-config", "namespace": "api", "kind": "ConfigMap", "creationPolicy": "Owner",
						"template": map[string]any{"engineVersion": "v1", "data": map[string]any{"app.properties": "redis.url={{ .REDIS_URL.Value }}\nqueue.name={{ .QUEUE_NAME.Value }}"}}}}},
					"status": status(ok(-3*time.Minute, "universal-auth", ""), nil)},
				{"metadata": meta("billing", "billing-env", 90*day), "spec": map[string]any{
					"infisicalAuthRef": authRef("billing"), "syncOptions": map[string]any{"refreshInterval": "1m"},
					"sources": []any{map[string]any{"projectSlug": "billing", "environmentSlug": "prod", "secretPath": "/"}},
					"targets": []any{map[string]any{"name": "billing-env", "namespace": "billing", "kind": "Secret", "creationPolicy": "Owner"}}},
					"status": status([]any{cond("LastReconcileStatus", "False", "failed to fetch secrets: 403 Forbidden: identity infisical-k8s-billing lacks read access to billing/prod", -2*time.Minute),
						cond("LastSuccessfulReconcileAt", "True", t(-26*time.Hour), -60*day), cond("LastReconcileAuthMethod", "True", "kubernetes-auth", -2*time.Minute)}, map[string]any{"error": true})},
				{"metadata": meta("web", "storefront-env", 120*day), "spec": map[string]any{
					"infisicalAuthRef": authRef("web"), "syncOptions": map[string]any{"refreshInterval": "1m"},
					"sources": []any{map[string]any{"projectSlug": "web-frontend", "environmentSlug": "staging", "secretPath": "/"}},
					"targets": []any{map[string]any{"name": "storefront-env", "namespace": "web", "kind": "Secret", "creationPolicy": "Orphan"}}},
					"status": status(ok(-3*time.Hour, "universal-auth", ""), nil)},
			},
			"InfisicalStaticSecretPush": {
				{"metadata": meta("data", "airflow-generated", 20*day), "spec": map[string]any{
					"infisicalAuthRef": authRef("data"), "syncOptions": map[string]any{"refreshInterval": "10m"},
					"sources": map[string]any{"secrets": []any{map[string]any{"name": "airflow-fernet", "namespace": "data"}}},
					"targets": []any{map[string]any{"projectSlug": "data-pipeline", "environmentSlug": "prod", "secretPath": "/airflow"}}},
					"status": status(ok(-4*time.Minute, "universal-auth", ""), map[string]any{"managedSecrets": map[string]any{"FERNET_KEY": "id1", "WEBSERVER_SECRET": "id2"}})},
			},
			"InfisicalDynamicSecretLease": {
				{"metadata": meta("api", "orders-db-ro", 7*day), "spec": map[string]any{
					"infisicalAuthRef": authRef("api"), "leaseOptions": map[string]any{"ttl": "1h"},
					"dynamicSecret": map[string]any{"projectSlug": "api-gateway", "environmentSlug": "prod", "secretPath": "/", "name": "orders-db-readonly"},
					"targets":       []any{map[string]any{"name": "orders-db-creds", "namespace": "api", "creationPolicy": "Owner"}}},
					"status": status(ok(-20*time.Minute, "universal-auth", "1 deployment(s): api/orders"), map[string]any{"lease": map[string]any{"id": "lease-7f3a", "version": 3, "expiresAt": t(40 * time.Minute), "lastRenewedAt": t(-20 * time.Minute)}})},
			},
			"InfisicalAuth": {
				{"metadata": meta("api", "infisical-auth", 60*day), "spec": map[string]any{"method": "universal", "infisicalConnectionRef": map[string]any{"name": "infisical", "namespace": "infisical-system"}},
					"status": map[string]any{"conditions": []any{cond("IsReady", "True", "authenticated", -10*time.Minute)}}},
				{"metadata": meta("billing", "infisical-auth", 90*day), "spec": map[string]any{"method": "kubernetes", "infisicalConnectionRef": map[string]any{"name": "infisical", "namespace": "infisical-system"}},
					"status": map[string]any{"conditions": []any{cond("IsReady", "True", "authenticated", -1*time.Hour)}}},
				{"metadata": meta("data", "infisical-auth", 20*day), "spec": map[string]any{"method": "universal", "infisicalConnectionRef": map[string]any{"name": "infisical", "namespace": "infisical-system"}},
					"status": map[string]any{"conditions": []any{cond("IsReady", "True", "authenticated", -1*time.Hour)}}},
				{"metadata": meta("web", "infisical-auth", 120*day), "spec": map[string]any{"method": "universal", "infisicalConnectionRef": map[string]any{"name": "infisical", "namespace": "infisical-system"}},
					"status": map[string]any{"conditions": []any{cond("IsReady", "False", "client secret ab12… expired", -3*time.Hour)}}},
			},
			"InfisicalConnection": {
				{"metadata": meta("infisical-system", "infisical", 120*day), "spec": map[string]any{"address": "https://app.infisical.com"},
					"status": map[string]any{"conditions": []any{cond("IsReady", "True", "", -1*day)}}},
			},
			"InfisicalSecret": {
				{"metadata": meta("billing", "stripe-legacy", 400*day), "spec": map[string]any{
					"hostAPI": "https://app.infisical.com/api", "resyncInterval": 60,
					"authentication":         map[string]any{"universalAuth": map[string]any{"secretsScope": map[string]any{"projectSlug": "billing", "envSlug": "prod", "secretsPath": "/"}, "credentialsRef": map[string]any{"secretName": "ua", "secretNamespace": "billing"}}},
					"managedSecretReference": map[string]any{"secretName": "stripe", "secretNamespace": "billing", "creationPolicy": "Orphan"}},
					"status": map[string]any{"conditions": []any{cond("ReadyToSyncSecrets", "True", fmt.Sprintf("Infisical controller has started syncing your secrets. Last reconcile synced %d secrets", 3), -30*time.Second),
						cond("AutoRedeployReady", "True", "", -1*day)}}},
			},
			// The legacy push controller's conditions are inverted: False = OK.
			"InfisicalPushSecret": {
				{"metadata": meta("data", "dbt-profile-push", 200*day), "spec": map[string]any{
					"hostAPI": "https://app.infisical.com/api", "resyncInterval": "5m", "updatePolicy": "Replace",
					"destination":    map[string]any{"projectId": "p-data", "environmentSlug": "prod", "secretsPath": "/dbt"},
					"push":           map[string]any{"secret": map[string]any{"secretName": "dbt-profile", "secretNamespace": "data"}},
					"authentication": map[string]any{"universalAuth": map[string]any{"credentialsRef": map[string]any{"secretName": "ua", "secretNamespace": "data"}}}},
					"status": map[string]any{"managedSecrets": map[string]any{"DBT_USER": "a", "DBT_PASSWORD": "b"}, "conditions": []any{
						cond("Reconcile", "False", "Reconcile succeeded, secrets were pushed to Infisical", -2*time.Minute),
						cond("FailedToCreateSecrets", "False", "No errors encountered, no secrets failed to be created in Infisical", -2*time.Minute)}}},
			},

			// External Secrets Operator: Infisical stores and what uses them,
			// next to a Vault store that infi9 must leave out.
			"ClusterSecretStore." + GroupESO: {
				{"metadata": withLabels(meta("", "infisical", 200*day), map[string]any{"secrets.example.com/provider": "infisical"}), "spec": map[string]any{"provider": map[string]any{"infisical": map[string]any{
					"hostAPI":      "https://app.infisical.com/api",
					"auth":         map[string]any{"universalAuthCredentials": map[string]any{"clientId": map[string]any{"name": "infisical-ua", "key": "clientId", "namespace": "external-secrets"}, "clientSecret": map[string]any{"name": "infisical-ua", "key": "clientSecret", "namespace": "external-secrets"}}},
					"secretsScope": map[string]any{"projectSlug": "api-gateway", "environmentSlug": "prod", "secretsPath": "/", "recursive": true}}}},
					"status": map[string]any{"capabilities": "ReadWrite", "conditions": []any{esoCond("Ready", "True", "Valid", "store validated", t(-2*day))}}},
				{"metadata": meta("", "vault", 300*day), "spec": map[string]any{"provider": map[string]any{"vault": map[string]any{"server": "https://vault.example.com"}}},
					"status": map[string]any{"conditions": []any{esoCond("Ready", "True", "Valid", "store validated", t(-2*day))}}},
			},
			"SecretStore." + GroupESO: {
				// Reads Secrets in its own namespace: here the one the operator writes.
				{"metadata": meta("api", "cluster-secrets", 50*day), "spec": map[string]any{"provider": map[string]any{"kubernetes": map[string]any{
					"remoteNamespace": "api", "server": map[string]any{"caProvider": map[string]any{"type": "ConfigMap", "name": "kube-root-ca.crt", "key": "ca.crt"}},
					"auth": map[string]any{"serviceAccount": map[string]any{"name": "eso-reader"}}}}},
					"status": map[string]any{"conditions": []any{esoCond("Ready", "True", "Valid", "store validated", t(-2*day))}}},
				{"metadata": meta("data", "infisical-data", 100*day), "spec": map[string]any{"provider": map[string]any{"infisical": map[string]any{
					"auth":         map[string]any{"kubernetesAuthCredentials": map[string]any{"identityId": map[string]any{"name": "infisical-k8s", "key": "identityId"}}},
					"secretsScope": map[string]any{"projectSlug": "data-pipeline", "environmentSlug": "prod", "secretsPath": "/airflow"}}}},
					"status": map[string]any{"conditions": []any{esoCond("Ready", "False", "ValidationFailed", "unable to validate store: kubernetes auth login: 401 Unauthorized: identity not configured for Kubernetes Auth", t(-30*time.Minute))}}},
			},
			"ExternalSecret." + GroupESO: {
				{"metadata": meta("api", "gateway-config", 50*day), "spec": map[string]any{
					"secretStoreRef": map[string]any{"name": "cluster-secrets"}, "refreshInterval": "5m",
					"dataFrom": []any{map[string]any{"extract": map[string]any{"key": "api-gateway-env"}}},
					"target": map[string]any{"name": "gateway-config", "template": map[string]any{"engineVersion": "v2", "mergePolicy": "Replace", "data": map[string]any{
						"config.yaml": "database:\n  url: {{ .DATABASE_URL }}\nredis:\n  url: {{ .REDIS_URL }}\n",
						"DSN":         "{{ .DATABASE_URL | replace \"postgres://\" \"postgresql://\" }}"},
						"templateFrom": []any{map[string]any{"configMap": map[string]any{"name": "gateway-config-tpl", "items": []any{map[string]any{"key": "nginx.conf", "templateAs": "Values"}}}}}}}},
					"status": map[string]any{"refreshTime": t(-2 * time.Minute), "conditions": []any{esoCond("Ready", "True", "SecretSynced", "secret synced", t(-50*day))}}},
				{"metadata": withOwner(meta("api", "registry-credentials", 150*day), "ClusterExternalSecret", "registry-pull-secret"), "spec": map[string]any{
					"secretStoreRef": map[string]any{"kind": "ClusterSecretStore", "name": "infisical"}, "refreshInterval": "1h",
					"target":   map[string]any{"name": "registry-credentials", "template": map[string]any{"type": "kubernetes.io/dockerconfigjson", "data": map[string]any{".dockerconfigjson": "{{ .REGISTRY_DOCKERCONFIG }}"}}},
					"dataFrom": []any{map[string]any{"extract": map[string]any{"key": "REGISTRY_DOCKERCONFIG"}}}},
					"status": map[string]any{"refreshTime": t(-30 * time.Minute), "conditions": []any{esoCond("Ready", "True", "SecretSynced", "secret synced", t(-20*day))}}},
				{"metadata": meta("api", "gateway-tls-keys", 45*day), "spec": map[string]any{
					"secretStoreRef": map[string]any{"kind": "ClusterSecretStore", "name": "infisical"}, "refreshInterval": "15m",
					"target": map[string]any{"name": "gateway-keys", "template": map[string]any{"engineVersion": "v2", "data": map[string]any{
						"keys.json": `{"jwt": "{{ .jwt }}", "redis": "{{ .redis | b64enc }}"}`}}},
					"data": []any{map[string]any{"secretKey": "jwt", "remoteRef": map[string]any{"key": "JWT_SIGNING_KEY"}}, map[string]any{"secretKey": "redis", "remoteRef": map[string]any{"key": "backend/REDIS_URL"}}}},
					"status": map[string]any{"refreshTime": t(-6 * time.Minute), "syncedResourceVersion": "1-abc", "conditions": []any{esoCond("Ready", "True", "SecretSynced", "secret synced", t(-40*day))}}},
				{"metadata": meta("data", "airflow-connections", 30*day), "spec": map[string]any{
					"secretStoreRef": map[string]any{"name": "infisical-data"}, "refreshInterval": "1h",
					"dataFrom": []any{map[string]any{"find": map[string]any{"path": "/airflow", "name": map[string]any{"regexp": "^AIRFLOW_CONN_"}}}}},
					"status": map[string]any{"refreshTime": t(-5 * time.Hour), "conditions": []any{esoCond("Ready", "False", "SecretSyncedError", "could not get secret data from provider: SecretStore \"infisical-data\" is not ready", t(-30*time.Minute))}}},
				{"metadata": meta("web", "legacy-vault-creds", 300*day), "spec": map[string]any{
					"secretStoreRef": map[string]any{"kind": "ClusterSecretStore", "name": "vault"}, "refreshInterval": "1h"},
					"status": map[string]any{"refreshTime": t(-10 * time.Minute), "conditions": []any{esoCond("Ready", "True", "SecretSynced", "secret synced", t(-100*day))}}},
			},
			"ClusterExternalSecret." + GroupESO: {
				{"metadata": meta("", "registry-pull-secret", 150*day), "spec": map[string]any{
					"externalSecretName": "registry-credentials", "namespaceSelectors": []any{map[string]any{"matchLabels": map[string]any{"pull-secret": "true"}}},
					"externalSecretSpec": map[string]any{"secretStoreRef": map[string]any{"kind": "ClusterSecretStore", "name": "infisical"}, "refreshInterval": "1h",
						"target":   map[string]any{"name": "registry-credentials", "template": map[string]any{"type": "kubernetes.io/dockerconfigjson", "data": map[string]any{".dockerconfigjson": "{{ .REGISTRY_DOCKERCONFIG }}"}}},
						"dataFrom": []any{map[string]any{"extract": map[string]any{"key": "REGISTRY_DOCKERCONFIG"}}}}},
					"status": map[string]any{"externalSecretName": "registry-credentials", "provisionedNamespaces": []any{"api", "billing", "web"},
						"conditions": []any{esoCond("Ready", "True", "", "", t(-20*day))}}},
			},
			"PushSecret." + GroupESO: {
				{"metadata": meta("api", "push-generated-jwt", 10*day), "spec": map[string]any{
					"refreshInterval": "1h", "secretStoreRefs": []any{map[string]any{"kind": "ClusterSecretStore", "labelSelector": map[string]any{"matchLabels": map[string]any{"secrets.example.com/provider": "infisical"}}}},
					"selector": map[string]any{"secret": map[string]any{"name": "jwt-keypair"}},
					"data":     []any{map[string]any{"match": map[string]any{"secretKey": "public.pem", "remoteRef": map[string]any{"remoteKey": "JWT_PUBLIC_KEY"}}}}},
					"status": map[string]any{"refreshTime": t(-25 * time.Minute), "syncedPushSecrets": map[string]any{"ClusterSecretStore/infisical": map[string]any{"JWT_PUBLIC_KEY": map[string]any{}}},
						"conditions": []any{esoCond("Ready", "True", "Synced", "PushSecret synced successfully", t(-10*day))}}},
			},

			// cert-manager: the Infisical PKI issuer, an ACME issuer pointing
			// at Infisical and one at Let's Encrypt (left out), and certificates.
			"ClusterIssuer." + GroupPKIIssuer: {
				{"metadata": meta("", "infisical-pki", 90*day), "spec": map[string]any{"url": "https://app.infisical.com", "application": "internal-services", "profile": "tls-server-90d",
					"authentication": map[string]any{"method": "kubernetes", "kubernetes": map[string]any{"identityIdRef": map[string]any{"name": "pki-issuer", "namespace": "cert-manager", "key": "identityId"}}}},
					"status": map[string]any{"conditions": []any{esoCond("Ready", "True", "IssuerReconciler", "Success", t(-1*day))}}},
			},
			"Issuer." + GroupCertManager: {
				{"metadata": meta("web", "infisical-acme", 60*day), "spec": map[string]any{"acme": map[string]any{
					"server": "https://app.infisical.com/api/v1/cert-manager/acme/applications/9b1c-web/profiles/4f2e-public/directory", "email": "ops@acme.dev",
					"externalAccountBinding": map[string]any{"keyID": "kid-7d1e", "keySecretRef": map[string]any{"name": "infisical-eab", "key": "secret"}}}},
					"status": map[string]any{"acme": map[string]any{"uri": "https://app.infisical.com/api/v1/cert-manager/acme/profiles/4f2e-public/accounts/1"},
						"conditions": []any{esoCond("Ready", "True", "ACMEAccountRegistered", "The ACME account was registered with the ACME server", t(-60*day))}}},
			},
			"ClusterIssuer." + GroupCertManager: {
				{"metadata": meta("", "letsencrypt-prod", 400*day), "spec": map[string]any{"acme": map[string]any{"server": "https://acme-v02.api.letsencrypt.org/directory", "email": "ops@acme.dev"}},
					"status": map[string]any{"conditions": []any{esoCond("Ready", "True", "ACMEAccountRegistered", "The ACME account was registered with the ACME server", t(-400*day))}}},
			},
			"Certificate." + GroupCertManager: {
				{"metadata": meta("api", "gateway-internal-tls", 80*day), "spec": map[string]any{"secretName": "gateway-internal-tls", "commonName": "gateway.api.svc",
					"dnsNames": []any{"gateway.api.svc", "gateway.api.svc.cluster.local"}, "issuerRef": map[string]any{"name": "infisical-pki", "kind": "ClusterIssuer", "group": GroupPKIIssuer}},
					"status": map[string]any{"notBefore": t(-20 * day), "notAfter": t(70 * day), "renewalTime": t(40 * day), "revision": 3,
						"conditions": []any{esoCond("Ready", "True", "Ready", "Certificate is up to date and has not expired", t(-20*day))}}},
				{"metadata": meta("billing", "billing-mtls", 200*day), "spec": map[string]any{"secretName": "billing-mtls", "dnsNames": []any{"billing.billing.svc"},
					"issuerRef": map[string]any{"name": "infisical-pki", "kind": "ClusterIssuer", "group": GroupPKIIssuer}},
					"status": map[string]any{"notBefore": t(-88 * day), "notAfter": t(2 * day), "renewalTime": t(-28 * day), "revision": 2,
						"conditions": []any{esoCond("Ready", "False", "Failed", "The certificate request has failed to complete and will be retried: profile tls-server-90d does not allow DNS name billing.billing.svc", t(-28*day)),
							esoCond("Issuing", "False", "Failed", "The certificate request has failed to complete and will be retried", t(-28*day))}}},
				{"metadata": meta("web", "storefront-public", 60*day), "spec": map[string]any{"secretName": "storefront-tls", "dnsNames": []any{"shop.acme.dev"},
					"issuerRef": map[string]any{"name": "infisical-acme"}},
					"status": map[string]any{"notBefore": t(-10 * day), "notAfter": t(80 * day), "renewalTime": t(50 * day),
						"conditions": []any{esoCond("Ready", "True", "Ready", "Certificate is up to date and has not expired", t(-10*day))}}},
				{"metadata": meta("web", "marketing-site", 300*day), "spec": map[string]any{"secretName": "marketing-tls", "dnsNames": []any{"www.acme.dev"},
					"issuerRef": map[string]any{"name": "letsencrypt-prod", "kind": "ClusterIssuer"}},
					"status": map[string]any{"notAfter": t(60 * day), "conditions": []any{esoCond("Ready", "True", "Ready", "Certificate is up to date and has not expired", t(-30*day))}}},
			},
		},
	}
}

func withLabels(meta map[string]any, labels map[string]any) map[string]any {
	meta["labels"] = labels
	return meta
}

// esoCond is an unprefixed (ESO / cert-manager style) condition.
func esoCond(typ, status, reason, msg, at string) map[string]any {
	return map[string]any{"type": typ, "status": status, "reason": reason, "message": msg, "lastTransitionTime": at}
}

func withOwner(meta map[string]any, kind, name string) map[string]any {
	meta["ownerReferences"] = []any{map[string]any{"kind": kind, "name": name, "apiVersion": GroupESO + "/v1", "controller": true}}
	return meta
}

// demoPods: workloads using the demo's Secrets. The literal env value
// (hunter2) must never surface: infi9 keeps only references.
func demoPods() []map[string]any {
	pod := func(ns, name, rsOrKind, owner, hash string, ready bool, waiting string, spec map[string]any) map[string]any {
		labels := map[string]any{"app": name}
		if hash != "" {
			labels["pod-template-hash"] = hash
		}
		cs := map[string]any{"ready": ready, "state": map[string]any{"running": map[string]any{}}}
		if waiting != "" {
			cs["state"] = map[string]any{"waiting": map[string]any{"reason": waiting}}
		}
		return map[string]any{
			"metadata": map[string]any{"namespace": ns, "name": name, "labels": labels, "ownerReferences": []any{map[string]any{"kind": rsOrKind, "name": owner}}},
			"spec":     spec,
			"status":   map[string]any{"phase": "Running", "conditions": []any{map[string]any{"type": "Ready", "status": map[bool]string{true: "True", false: "False"}[ready]}}, "containerStatuses": []any{cs}},
		}
	}
	gateway := map[string]any{
		"imagePullSecrets": []any{map[string]any{"name": "registry-credentials"}},
		"containers": []any{map[string]any{"name": "gateway",
			"env":     []any{map[string]any{"name": "ADMIN_PASSWORD", "value": "hunter2"}, map[string]any{"name": "JWT", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": "gateway-keys", "key": "keys.json"}}}},
			"envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "gateway-config"}}}}},
		"volumes": []any{map[string]any{"name": "tls", "secret": map[string]any{"secretName": "gateway-internal-tls"}}, map[string]any{"name": "unrelated", "secret": map[string]any{"secretName": "some-other-secret"}}},
	}
	worker := map[string]any{"containers": []any{map[string]any{"name": "worker", "envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "api-gateway-env"}}}}},
		"volumes": []any{map[string]any{"name": "props", "configMap": map[string]any{"name": "backend-config"}}}}
	orders := map[string]any{"containers": []any{map[string]any{"name": "orders", "envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "orders-db-creds"}}}}}}
	billing := map[string]any{"containers": []any{map[string]any{"name": "api", "envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "billing-env"}}}}},
		"volumes": []any{map[string]any{"name": "mtls", "projected": map[string]any{"sources": []any{map[string]any{"secret": map[string]any{"name": "billing-mtls"}}}}}}}
	shop := map[string]any{"containers": []any{map[string]any{"name": "web", "envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "storefront-env"}}}}},
		"volumes": []any{map[string]any{"name": "tls", "secret": map[string]any{"secretName": "storefront-tls"}}}}
	airflow := map[string]any{"containers": []any{map[string]any{"name": "scheduler", "envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "airflow-connections"}}}}}}
	return []map[string]any{
		pod("api", "gateway-7c9f8d6b5-x2k4p", "ReplicaSet", "gateway-7c9f8d6b5", "7c9f8d6b5", true, "", gateway),
		pod("api", "gateway-7c9f8d6b5-q8m1z", "ReplicaSet", "gateway-7c9f8d6b5", "7c9f8d6b5", true, "", gateway),
		pod("api", "worker-5d4c7b9f8-hh2lt", "ReplicaSet", "worker-5d4c7b9f8", "5d4c7b9f8", false, "CrashLoopBackOff", worker),
		pod("api", "orders-0", "StatefulSet", "orders", "", true, "", orders),
		pod("billing", "billing-api-6b8d9c7f5-m4n2b", "ReplicaSet", "billing-api-6b8d9c7f5", "6b8d9c7f5", false, "CreateContainerConfigError", billing),
		pod("web", "storefront-58f7c6d9b-p9z7w", "ReplicaSet", "storefront-58f7c6d9b", "58f7c6d9b", true, "", shop),
		pod("data", "airflow-scheduler-0", "StatefulSet", "airflow-scheduler", "", false, "CreateContainerConfigError", airflow),
	}
}
