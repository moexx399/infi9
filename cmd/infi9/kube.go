package main

import (
	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/kube"
)

// kubeLister builds the kubectl-backed reader for one kubeconfig context
// ("" = kubernetes.context, then kubectl's current).
func kubeLister(cfg *config.Config, ctxOverride string) kube.Lister {
	k := cfg.Kubernetes
	if ctxOverride != "" {
		k.Context = ctxOverride
	}
	return &kube.Kubectl{Path: k.Kubectl, KubeCtx: k.Context, Namespace: k.Namespace, SecretMetadata: k.SecretMetadata}
}

// kubeClusters returns the readers for every configured cluster: the main
// one, then kubernetes.contexts (deduplicated).
func kubeClusters(cfg *config.Config, ctxOverride string) []kube.Lister {
	main := kubeLister(cfg, ctxOverride)
	out := []kube.Lister{main}
	seen := map[string]bool{main.Context(): true}
	for _, c := range cfg.Kubernetes.Contexts {
		if !seen[c] {
			seen[c] = true
			out = append(out, kubeLister(cfg, c))
		}
	}
	return out
}
