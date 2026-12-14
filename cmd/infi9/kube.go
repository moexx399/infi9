package main

import (
	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/kube"
)

// kubeLister builds the kubectl-backed reader for the operator resources.
func kubeLister(cfg *config.Config, ctxOverride string) kube.Lister {
	k := cfg.Kubernetes
	if ctxOverride != "" {
		k.Context = ctxOverride
	}
	return &kube.Kubectl{Path: k.Kubectl, KubeCtx: k.Context, Namespace: k.Namespace}
}
