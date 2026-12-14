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
	Lists   map[string][]map[string]any // by Kind
	Missing map[string]bool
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
	if f.Missing[k.Kind] {
		return nil, ErrNotInstalled
	}
	items := f.Lists[k.Kind]
	if items == nil {
		items = []map[string]any{}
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
					"targets": []any{map[string]any{"name": "backend-config", "namespace": "api", "kind": "ConfigMap", "creationPolicy": "Owner"}}},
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
		},
	}
}
