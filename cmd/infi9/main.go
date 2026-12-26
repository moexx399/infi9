// Command infi9 is a k9s-style terminal UI for Infisical.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/moexx399/infi9/internal/config"
	"github.com/moexx399/infi9/internal/creds"
	"github.com/moexx399/infi9/internal/infisical"
	"github.com/moexx399/infi9/internal/kube"
	"github.com/moexx399/infi9/internal/report"
	"github.com/moexx399/infi9/internal/termtext"
	"github.com/moexx399/infi9/internal/ui"
	"golang.org/x/term"
)

var version = "dev"

const usage = `infi9: a k9s-style terminal UI for Infisical (read-only)

Usage:
  infi9 [flags]                 open the TUI
  infi9 ctx list                list contexts
  infi9 ctx add NAME [flags]    add or update a context
  infi9 ctx use NAME            set the current context
  infi9 ctx rm NAME             remove a context and its stored credential
  infi9 login [NAME]            store a context's client secret or token in the OS keyring
  infi9 logout [NAME]           remove it from the keyring
  infi9 report [CHECK...]       health report for cron/CI (exit 0 ok, 1 warn, 2 crit, 3 unknown)
  infi9 status [CHECK...]       one-line status for tmux (see infi9 report --help)
  infi9 xray -n NAMESPACE       print a namespace's Infisical flows and problems (see infi9 xray --help)
  infi9 version

TUI flags:
  --context NAME    context to open (default: current context)
  --project REF     project ID, slug or name to open
  --env SLUG        environment to open
  --path PATH       secret path to open (default /)
  --refresh DUR     auto-refresh interval, e.g. 30s (default: config, off)
  --demo            explore sample data without an Infisical server
  --readonly        disable reviews of PAM and change requests (infi9's only writes)
  --no-mouse        leave the mouse to the terminal (native text selection)
  --no-cache        ignore the on-disk metadata cache for this run
  --kube-context C  kubeconfig context for :k8s (default: kubernetes.context, then kubectl's current)
  --skin NAME       color skin: default, dracula, monokai, nord, solarized-dark
  --debug-log FILE  log API requests (method, path, status, timing; never values)

Credentials come from the environment first (INFISICAL_UNIVERSAL_AUTH_CLIENT_ID,
INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET, INFISICAL_MACHINE_IDENTITY_ID,
INFISICAL_JWT, INFISICAL_TOKEN), then the OS keyring. oidc-auth contexts can
read the JWT from a file or command instead (auth.jwtFile, auth.jwtCommand).
With no config file, those variables plus INFISICAL_DOMAIN form an implicit
context named "env".

Config: %s
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		printErr(os.Stderr, err)
		os.Exit(1)
	}
}

// printErr prints err, which may quote a server or another program. An API
// error stays on one line; others, such as kubectl's, may have several.
func printErr(w io.Writer, err error) {
	clean := termtext.CleanLines
	var apiErr *infisical.APIError
	if errors.As(err, &apiErr) {
		clean = termtext.Clean
	}
	fmt.Fprintln(w, "infi9:", clean(err.Error()))
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "ctx", "context", "contexts":
			return runCtx(args[1:])
		case "login":
			return runLogin(args[1:])
		case "report":
			code, err := runReport(args[1:], os.Stdout)
			if err != nil {
				printErr(os.Stderr, err)
			}
			os.Exit(code)
		case "status":
			os.Exit(runStatus(args[1:], os.Stdout, os.Stderr))
		case "xray":
			code, err := runXray(args[1:], os.Stdout)
			if err != nil {
				printErr(os.Stderr, err)
			}
			os.Exit(code)
		case "logout":
			return runLogout(args[1:])
		case "version", "--version", "-v":
			fmt.Println("infi9", version)
			return nil
		case "help", "-h", "--help":
			fmt.Printf(usage, config.DefaultPath())
			return nil
		}
	}
	return runTUI(args)
}

func runTUI(args []string) error {
	fs := flag.NewFlagSet("infi9", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprintf(os.Stderr, usage, config.DefaultPath()) }
	ctxName := fs.String("context", "", "")
	project := fs.String("project", "", "")
	env := fs.String("env", "", "")
	path := fs.String("path", "", "")
	refresh := fs.Duration("refresh", -1, "")
	demo := fs.Bool("demo", false, "")
	readOnly := fs.Bool("readonly", false, "")
	noMouse := fs.Bool("no-mouse", false, "")
	noCache := fs.Bool("no-cache", false, "")
	kubeCtx := fs.String("kube-context", "", "")
	skin := fs.String("skin", "", "")
	debugLog := fs.String("debug-log", "", "")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q (see infi9 --help)", fs.Arg(0))
	}

	cfg, err := config.Load(config.DefaultPath())
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if *debugLog != "" {
		f, err := os.OpenFile(*debugLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		logger = slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}

	skinName := cfg.Skin
	if *skin != "" {
		skinName = *skin
	}
	if err := ui.ApplySkin(skinName, cfg.Colors); err != nil {
		return fmt.Errorf("%s: %w", cfg.Path(), err)
	}
	hotkeys := make([]ui.Hotkey, 0, len(cfg.Hotkeys))
	for _, h := range cfg.Hotkeys {
		hotkeys = append(hotkeys, ui.Hotkey{Key: h.Key, Command: h.Command, Description: h.Description})
	}
	plugins := make([]ui.Plugin, 0, len(cfg.Plugins))
	for _, p := range cfg.Plugins {
		plugins = append(plugins, ui.Plugin{Name: p.Name, Key: p.Key, Scopes: p.Scopes, Command: p.Command, Args: p.Args,
			Background: p.Background, Confirm: p.Confirm, Description: p.Description})
	}
	if err := ui.ValidateExtensions(hotkeys, plugins); err != nil {
		return fmt.Errorf("%s: %w", cfg.Path(), err)
	}

	opts := ui.Options{
		ReadOnly:        *readOnly || cfg.ReadOnly,
		Hotkeys:         hotkeys,
		Plugins:         plugins,
		Version:         version,
		Project:         *project,
		Env:             *env,
		Path:            *path,
		RefreshInterval: cfg.RefreshInterval.Duration,
		ClipboardClear:  cfg.ClipboardClearAfter.Duration,
		NoMouse:         *noMouse || (cfg.Mouse != nil && !*cfg.Mouse),
		StateDir:        report.DefaultCacheDir(),
		CacheTTL:        cfg.Cache.TTL.Duration,
	}
	opts.Kube, opts.KubeInPulse = kubeLister(cfg, *kubeCtx), cfg.Kubernetes.Enabled
	opts.KubeClusters = kubeClusters(cfg, *kubeCtx)
	opts.KubeFor = func(name string) kube.Lister { return kubeLister(cfg, name) }
	if cfg.Cache.Enabled && !*noCache {
		opts.CacheDir = report.DefaultCacheDir()
	}
	if *refresh >= 0 {
		opts.RefreshInterval = *refresh
	}

	if *demo {
		fake := infisical.NewDemo()
		// Demo as a user, so change requests and approvals can be tried.
		fake.Who = infisical.Identity{Kind: "user", ID: "u-dana", Name: "dana@acme.dev", OrgID: fake.Who.OrgID, OrgName: fake.Who.OrgName, OrgSlug: fake.Who.OrgSlug}
		opts.Kube, opts.KubeInPulse = kube.NewDemo(time.Now()), true
		opts.KubeClusters = []kube.Lister{opts.Kube, kube.NewDemoStaging(time.Now())}
		opts.KubeFor = kube.DemoCluster
		opts.Contexts = []config.Context{{Name: "demo", Host: fake.Host(), Auth: config.Auth{Method: "demo"}}}
		opts.Current = "demo"
		opts.Connect = func(context.Context, config.Context) (infisical.API, error) { return fake, nil }
	} else {
		opts.Config = cfg
		opts.Contexts = cfg.Contexts
		if envCtx, ok := config.FromEnv(); ok {
			if _, clash := cfg.Get(envCtx.Name); !clash {
				opts.Contexts = append(opts.Contexts, envCtx)
			}
		}
		if len(opts.Contexts) == 0 {
			return fmt.Errorf("no contexts configured.\n\nAdd one, for example:\n  infi9 ctx add prod --host https://infisical.example.com --auth universal-auth --client-id <id>\n  infi9 login prod\n\nor set INFISICAL_UNIVERSAL_AUTH_CLIENT_ID/SECRET (or INFISICAL_MACHINE_IDENTITY_ID + INFISICAL_JWT, or INFISICAL_TOKEN), or try: infi9 --demo")
		}
		opts.Current = *ctxName
		if opts.Current == "" {
			if cur, ok := cfg.Current(); ok {
				opts.Current = cur.Name
			} else if len(opts.Contexts) == 1 {
				opts.Current = opts.Contexts[0].Name
			}
		}
		if *ctxName != "" {
			found := false
			for _, c := range opts.Contexts {
				found = found || c.Name == *ctxName
			}
			if !found {
				return fmt.Errorf("unknown context %q", *ctxName)
			}
		}
		opts.Connect = func(ctx context.Context, c config.Context) (infisical.API, error) {
			cl, err := connect(ctx, c, logger)
			if err != nil {
				return nil, err // not a typed nil *Client
			}
			return cl, nil
		}
	}

	app, err := ui.New(opts)
	if err != nil {
		return err
	}
	return app.Run()
}

func connect(ctx context.Context, c config.Context, logger *slog.Logger) (*infisical.Client, error) {
	auth, err := creds.Authenticator(c)
	if err != nil {
		return nil, err
	}
	cl, err := infisical.New(infisical.Options{
		Host:      c.Host,
		Auth:      auth,
		TLS:       infisical.TLSOptions{CAFile: c.TLS.CAFile, InsecureSkipVerify: c.TLS.InsecureSkipVerify},
		UserAgent: "infi9/" + version,
		Logger:    logger,
	})
	if err != nil {
		return nil, err
	}
	if err := cl.Login(ctx); err != nil {
		return nil, err
	}
	return cl, nil
}

func loadConfig() (*config.Config, error) { return config.Load(config.DefaultPath()) }

func runCtx(args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	switch args[0] {
	case "list", "ls":
		if len(cfg.Contexts) == 0 {
			fmt.Println("No contexts. Add one with: infi9 ctx add NAME --host HOST --auth universal-auth --client-id ID")
			return nil
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "CURRENT\tNAME\tHOST\tAUTH\tPROJECT\tENV")
		cur, _ := cfg.Current()
		for _, c := range cfg.Contexts {
			mark := ""
			if cur != nil && cur.Name == c.Name {
				mark = "*"
			}
			host, err := infisical.NormalizeHost(c.Host)
			if err != nil {
				host = c.Host
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", mark, c.Name, host, c.Auth.Method, c.Project, c.Environment)
		}
		return w.Flush()
	case "use":
		if len(args) != 2 {
			return errors.New("usage: infi9 ctx use NAME")
		}
		if _, ok := cfg.Get(args[1]); !ok {
			return fmt.Errorf("unknown context %q", args[1])
		}
		cfg.CurrentContext = args[1]
		if err := cfg.Save(); err != nil {
			return err
		}
		fmt.Printf("Switched to context %q.\n", args[1])
		return nil
	case "rm", "remove", "delete":
		if len(args) != 2 {
			return errors.New("usage: infi9 ctx rm NAME")
		}
		c, ok := cfg.Get(args[1])
		if !ok {
			return fmt.Errorf("unknown context %q", args[1])
		}
		if kind := creds.KindFor(c.Auth.Method); kind != "" {
			_ = creds.Delete(c.Name, kind)
		}
		cfg.Remove(args[1])
		if err := cfg.Save(); err != nil {
			return err
		}
		fmt.Printf("Removed context %q.\n", args[1])
		return nil
	case "add", "set":
		return ctxAdd(cfg, args[1:])
	}
	return fmt.Errorf("unknown ctx subcommand %q", args[0])
}

func ctxAdd(cfg *config.Config, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: infi9 ctx add NAME --host HOST --auth universal-auth|oidc-auth|token|infisical-cli [--client-id ID] [--identity-id ID] [--jwt-file FILE | --jwt-command CMD] [--org-slug SLUG] [--project REF] [--env SLUG] [--path PATH] [--danger] [--ca-file FILE] [--insecure-skip-verify] [--cli-path PATH] [--cli-profile NAME]")
	}
	name := args[0]
	c := config.Context{Name: name}
	if old, ok := cfg.Get(name); ok {
		c = *old
	}
	fs := flag.NewFlagSet("ctx add", flag.ContinueOnError)
	host := fs.String("host", c.Host, "us, eu, or the URL of a self-hosted instance")
	method := fs.String("auth", c.Auth.Method, "universal-auth, oidc-auth, token or infisical-cli")
	clientID := fs.String("client-id", c.Auth.ClientID, "")
	identityID := fs.String("identity-id", c.Auth.IdentityID, "machine identity ID (oidc-auth)")
	jwtFile := fs.String("jwt-file", c.Auth.JWTFile, "file holding the OIDC JWT, re-read on every login (oidc-auth)")
	jwtCommand := fs.String("jwt-command", c.Auth.JWTCommand, "shell command printing the OIDC JWT (oidc-auth)")
	org := fs.String("org-slug", c.Auth.OrganizationSlug, "")
	cliPath := fs.String("cli-path", c.Auth.CLIPath, "")
	cliProfile := fs.String("cli-profile", c.Auth.Profile, "Infisical CLI login profile (infisical-cli)")
	project := fs.String("project", c.Project, "")
	env := fs.String("env", c.Environment, "")
	path := fs.String("path", c.Path, "")
	danger := fs.Bool("danger", c.Danger, "")
	ro := fs.Bool("readonly", c.ReadOnly, "")
	ca := fs.String("ca-file", c.TLS.CAFile, "")
	insecure := fs.Bool("insecure-skip-verify", c.TLS.InsecureSkipVerify, "")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	h, err := infisical.NormalizeHost(*host)
	if err != nil {
		return err
	}
	c.Host = h
	c.Auth = config.Auth{Method: *method, ClientID: *clientID, OrganizationSlug: *org, CLIPath: *cliPath, Profile: *cliProfile,
		IdentityID: *identityID, JWTFile: *jwtFile, JWTCommand: *jwtCommand}
	if c.Auth.Method == "" {
		c.Auth.Method = config.AuthUniversal
	}
	if c.Auth.Method == config.AuthUniversal && c.Auth.ClientID == "" {
		return errors.New("--client-id is required for universal-auth")
	}
	if c.Auth.Method == config.AuthOIDC && c.Auth.IdentityID == "" {
		return errors.New("--identity-id is required for oidc-auth")
	}
	if c.Auth.Method != config.AuthOIDC {
		c.Auth.IdentityID, c.Auth.JWTFile, c.Auth.JWTCommand = "", "", ""
	}
	c.Project, c.Environment, c.Path, c.Danger, c.ReadOnly = *project, *env, *path, *danger, *ro
	c.TLS = config.TLS{CAFile: *ca, InsecureSkipVerify: *insecure}
	cfg.Upsert(c)
	if cfg.CurrentContext == "" {
		cfg.CurrentContext = name
	}
	if err := cfg.Save(); err != nil {
		return err
	}
	fmt.Printf("Saved context %q to %s.\n", name, cfg.Path())
	switch {
	case creds.NeedsStoredSecret(c.Auth):
		fmt.Printf("Next: infi9 login %s   (stores the %s in the OS keyring)\n", name, creds.KindFor(c.Auth.Method))
	case c.Auth.Method == config.AuthOIDC:
		fmt.Printf("Next: infi9 login %s   (checks that the OIDC login works)\n", name)
	}
	return nil
}

func pickContext(cfg *config.Config, args []string) (*config.Context, error) {
	if len(args) > 1 {
		return nil, errors.New("too many arguments")
	}
	if len(args) == 1 {
		c, ok := cfg.Get(args[0])
		if !ok {
			return nil, fmt.Errorf("unknown context %q", args[0])
		}
		return c, nil
	}
	c, ok := cfg.Current()
	if !ok {
		return nil, errors.New("no current context; pass a context name")
	}
	return c, nil
}

func runLogin(args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	c, err := pickContext(cfg, args)
	if err != nil {
		return err
	}
	kind := creds.KindFor(c.Auth.Method)
	if kind == "" {
		host, err := infisical.NormalizeHost(c.Host)
		if err != nil {
			return err
		}
		fmt.Printf("Context %q uses the Infisical CLI's session; run: infisical login --domain %s\n", c.Name, host)
		return nil
	}
	if creds.NeedsStoredSecret(c.Auth) {
		label := "Client secret"
		switch kind {
		case creds.KindToken:
			label = "Access token"
		case creds.KindJWT:
			label = "OIDC JWT"
		}
		value, err := readSecret(fmt.Sprintf("%s for %s: ", label, c.Name))
		if err != nil {
			return err
		}
		if value == "" {
			return errors.New("nothing entered")
		}
		if err := creds.Save(c.Name, kind, value); err != nil {
			return err
		}
		fmt.Println("Stored in the OS keyring. Verifying…")
	} else {
		fmt.Println("The JWT comes from the context's jwtFile/jwtCommand; nothing to store. Verifying…")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cl, err := connect(ctx, *c, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		if creds.NeedsStoredSecret(c.Auth) {
			return fmt.Errorf("credential saved, but login failed: %w", err)
		}
		return fmt.Errorf("login failed: %w", err)
	}
	ps, err := cl.ListProjects(ctx)
	if err != nil {
		return fmt.Errorf("logged in, but listing projects failed: %w", err)
	}
	fmt.Printf("OK: logged in to %s, %d project(s) visible.\n", cl.Host(), len(ps))
	return nil
}

func runLogout(args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	c, err := pickContext(cfg, args)
	if err != nil {
		return err
	}
	kind := creds.KindFor(c.Auth.Method)
	if kind == "" {
		fmt.Printf("Context %q stores nothing; use `infisical logout` for the CLI session.\n", c.Name)
		return nil
	}
	if !creds.NeedsStoredSecret(c.Auth) {
		// Best-effort cleanup of a JWT stored before jwtFile/jwtCommand was
		// set; hosts without a keyring are fine.
		_ = creds.Delete(c.Name, kind)
		fmt.Printf("Context %q reads its JWT from jwtFile/jwtCommand; nothing stored in the OS keyring.\n", c.Name)
		return nil
	}
	if err := creds.Delete(c.Name, kind); err != nil {
		return err
	}
	fmt.Printf("Removed the %s for %q from the OS keyring.\n", kind, c.Name)
	return nil
}

// readSecret reads a line without echo when stdin is a terminal.
func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return strings.TrimSpace(string(b)), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
