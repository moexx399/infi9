package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
	"github.com/moexx399/infi9/internal/report"
)

const reportUsage = `Usage:
  infi9 report [CHECK...] [flags]   run health checks and print a report
  infi9 status [CHECK...] [flags]   one-line status for tmux and other status bars

Checks: expiry, syncs, rotations, findings, gateways, connections, kubernetes
(default: all; kubernetes only with kubernetes.enabled in the config)

Flags:
  --context NAME     context to use (default: current)
  --window DUR       expiry warning window, e.g. 30d, 72h (default 30d)
  --critical DUR     expiry critical window (default 7d)
  --demo             run against the built-in demo data
  --kube-context C   kubeconfig context for the kubernetes check
report only:
  --format FMT       text (default) or json
  --verbose          also list healthy items
  --exit-zero        always exit 0 (default: 0 ok, 1 warning, 2 critical, 3 unknown)
status only:
  --format FMT       tmux (default) or plain
  --cache DUR        reuse a cached result younger than this (default 5m; 0 disables)
  --label TEXT       prefix (default "infi9")

tmux:  set -g status-right '#(infi9 status) %%H:%%M'   (and set -g status-interval 60)
`

// parseDays accepts Go durations plus a "d" (days) suffix.
func parseDays(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		v, err := strconv.ParseFloat(n, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(v * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

type reportFlags struct {
	fs                            *flag.FlagSet
	ctxName, window, crit, format string
	demo, verbose, exitZero       bool
	cache                         time.Duration
	label, kubeCtx                string
}

func newReportFlags(name, defFormat string) *reportFlags {
	f := &reportFlags{fs: flag.NewFlagSet(name, flag.ContinueOnError)}
	f.fs.Usage = func() { fmt.Fprint(os.Stderr, reportUsage) }
	f.fs.StringVar(&f.ctxName, "context", "", "")
	f.fs.StringVar(&f.window, "window", "30d", "")
	f.fs.StringVar(&f.crit, "critical", "7d", "")
	f.fs.StringVar(&f.format, "format", defFormat, "")
	f.fs.BoolVar(&f.demo, "demo", false, "")
	f.fs.BoolVar(&f.verbose, "verbose", false, "")
	f.fs.BoolVar(&f.exitZero, "exit-zero", false, "")
	f.fs.DurationVar(&f.cache, "cache", 5*time.Minute, "")
	f.fs.StringVar(&f.label, "label", "infi9", "")
	f.fs.StringVar(&f.kubeCtx, "kube-context", "", "")
	return f
}

// parse accepts flags before and after the check names.
func (f *reportFlags) parse(args []string) ([]string, error) {
	var checks []string
	for {
		if err := f.fs.Parse(args); err != nil {
			return nil, err
		}
		if f.fs.NArg() == 0 {
			return checks, nil
		}
		checks = append(checks, f.fs.Arg(0))
		args = f.fs.Args()[1:]
	}
}

// kubeFor returns the cluster reader for reports and whether the
// kubernetes check runs by default.
func kubeFor(f *reportFlags) ([]kube.Lister, bool) {
	if f.demo {
		return []kube.Lister{kube.NewDemo(time.Now()), kube.NewDemoStaging(time.Now())}, true
	}
	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return nil, false
	}
	if f.kubeCtx != "" { // an explicit cluster: only that one
		return []kube.Lister{kubeLister(cfg, f.kubeCtx)}, cfg.Kubernetes.Enabled
	}
	return kubeClusters(cfg, ""), cfg.Kubernetes.Enabled
}

// reportTarget resolves the API, org and context name for headless runs.
func reportTarget(ctx context.Context, f *reportFlags) (infisical.API, string, string, error) {
	if f.demo {
		d := infisical.NewDemo()
		return d, d.Who.OrgID, "demo", nil
	}
	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return nil, "", "", err
	}
	var c *config.Context
	if f.ctxName != "" {
		c2, ok := cfg.Get(f.ctxName)
		if !ok {
			if e, ok := config.FromEnv(); ok && e.Name == f.ctxName {
				c2 = &e
			} else {
				return nil, "", "", fmt.Errorf("unknown context %q", f.ctxName)
			}
		}
		c = c2
	} else if cur, ok := cfg.Current(); ok {
		c = cur
	} else if e, ok := config.FromEnv(); ok {
		c = &e
	} else {
		return nil, "", "", errors.New("no context configured (see infi9 --help)")
	}
	cl, err := connect(ctx, *c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		return nil, "", c.Name, err
	}
	who, _ := cl.Whoami(ctx)
	return cl, who.OrgID, c.Name, nil
}

func (f *reportFlags) options(checks []string) (report.Options, error) {
	w, err := parseDays(f.window)
	if err != nil {
		return report.Options{}, err
	}
	c, err := parseDays(f.crit)
	if err != nil {
		return report.Options{}, err
	}
	return report.Options{Checks: checks, Window: w, Critical: c}, nil
}

// runReport implements `infi9 report`. It returns the process exit code.
func runReport(args []string, stdout io.Writer) (int, error) {
	f := newReportFlags("report", "text")
	checks, err := f.parse(args)
	if err != nil {
		return 3, err
	}
	o, err := f.options(checks)
	if err != nil {
		return 3, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	api, org, name, err := reportTarget(ctx, f)
	if err != nil {
		return 3, err
	}
	o.OrgID, o.Context = org, name
	o.Kube, o.KubeByDefault = kubeFor(f)
	r, err := report.Run(ctx, api, o)
	if err != nil {
		return 3, err
	}
	switch f.format {
	case "json":
		err = report.WriteJSON(stdout, r)
	case "text", "":
		err = report.WriteText(stdout, r, f.verbose)
	default:
		return 3, fmt.Errorf("unknown --format %q (text or json)", f.format)
	}
	if err != nil {
		return 3, err
	}
	if f.exitZero {
		return 0, nil
	}
	return int(r.Severity), nil
}

// runStatus implements `infi9 status`. Errors are rendered into the status
// line ("infi9 ?") rather than failing, so a status bar never shows a
// stack of error text.
func runStatus(args []string, stdout, stderr io.Writer) int {
	f := newReportFlags("status", "tmux")
	checks, err := f.parse(args)
	if err != nil {
		return 2
	}
	o, err := f.options(checks)
	if err != nil {
		fmt.Fprintln(stderr, "infi9:", err)
		return 2
	}
	tmux := f.format == "tmux"
	if !tmux && f.format != "plain" {
		fmt.Fprintf(stderr, "infi9: unknown --format %q (tmux or plain)\n", f.format)
		return 2
	}
	ctxKey := f.ctxName
	if f.demo {
		ctxKey = "demo"
	} else if ctxKey == "" {
		if cfg, err := config.Load(config.DefaultPath()); err == nil {
			if c, ok := cfg.Current(); ok {
				ctxKey = c.Name
			}
		}
	}
	produce := func(ctx context.Context) (report.Report, error) {
		api, org, name, err := reportTarget(ctx, f)
		if err != nil {
			return report.Report{}, err
		}
		o.OrgID, o.Context = org, name
		o.Kube, o.KubeByDefault = kubeFor(f)
		return report.Run(ctx, api, o)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var (
		r     *report.Report
		stale bool
	)
	if f.cache > 0 {
		c := report.Cache{Dir: report.DefaultCacheDir(), TTL: f.cache}
		if dir := os.Getenv("INFI9_CACHE_DIR"); dir != "" {
			c.Dir = dir
		}
		r, stale, err = c.Get(ctx, report.Key(ctxKey, o), produce)
	} else {
		var fresh report.Report
		fresh, err = produce(ctx)
		if err == nil {
			r = &fresh
		}
	}
	if err != nil && !errors.Is(err, report.ErrBusy) {
		fmt.Fprintln(stderr, "infi9:", err)
	}
	fmt.Fprintln(stdout, report.StatusLine(r, report.StatusOptions{Label: f.label, Tmux: tmux, Stale: stale}))
	return 0
}
