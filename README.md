<div align="center">
  <h1>infi9</h1>

  <p><strong>A k9s-style terminal UI for <a href="https://infisical.com">Infisical</a>.</strong><br>
  Browse secrets, certificates and privileged access on Infisical Cloud or a
  self-hosted instance without leaving the terminal.</p>

  <p>
    <a href="https://github.com/moexx399/infi9/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/moexx399/infi9/actions/workflows/ci.yml/badge.svg?branch=main"></a>
    <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/moexx399/infi9"></a>
    <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
  </p>
</div>

![Secrets view](docs/secrets.png)

## Highlights

- **Every project type.** Secrets Management (environments, folders,
  secrets, dynamic secrets), Certificate Manager (certificates, applications,
  CAs, profiles, alerts), Privileged Access Manager (accounts, folders,
  sessions, approvals), KMS (keys) and Secret Scanning (findings, data
  sources).
- **Operations views.** Find a key everywhere, diff a folder across
  environments, see what expires soon, which syncs and rotations are failing,
  who has access, the audit log, and a `:pulse` overview.
- **Start PAM sessions.** `s` on a PAM account hands the terminal to the
  official `infisical pam access` command, like k9s does with `kubectl exec`.
- **Read-only, except for reviews you can switch off.** infi9 never creates,
  updates or deletes secrets, certificates, keys or accounts, and never reads
  certificate private keys, KMS key material, PAM credentials or dynamic
  secret lease credentials. Its only state-changing calls are reviews:
  approving or rejecting a PAM access request or a secret change request
  (never merging it). Both always ask first and are disabled by
  `--readonly` or `readOnly: true`. Starting a PAM session is delegated to
  the Infisical CLI.
- **k9s extras.** Hotkeys, plugins that shell out with the current
  selection, color skins, mouse support and `:history`.
- **Change requests.** Secret change requests awaiting approval, with a
  per-key diff (values hidden until you ask), approve or reject from the
  terminal.
- **Kubernetes.** Every Infisical operator resource in your cluster
  (including the new v1beta1 `InfisicalStaticSecret`), plus External Secrets
  Operator and cert-manager resources backed by Infisical, with sync status,
  certificate expiry, and which resources use the folder you are looking at.
- **Headless health checks.** `infi9 report` for cron and CI (exit codes,
  JSON) and `infi9 status` for the tmux status bar.
- **Values stay hidden.** Listing never asks Infisical for values
  (`viewSecretValue=false`). A value is fetched only when you reveal (`x`),
  copy (`c`), compare or export it, and it is shown masked until then.
- **Cloud and self-hosted.** `us`, `eu` or any URL, with optional custom CA
  bundle. Falls back to older API routes on older self-hosted releases.
- **k9s muscle memory.** `:` commands, `/` regex filter, `esc` back,
  breadcrumbs, a header with context info and key hints, `1`-`9` to switch
  environment while staying on the same path.
- **Expiry at a glance.** Certificates sort by expiry; expired and revoked
  rows are red, rows inside 30 days (or the renew-before window) orange.
- **Compare across environments.** `ctrl-e` shows a key in every
  environment, grouped by value (`value A`, `value B`, `missing`) without
  displaying the values.

## Install

Homebrew (macOS, Linux):

```bash
brew tap moexx399/tap
brew trust --cask moexx399/tap/infi9   # Homebrew 6+ requires trusting non-official taps
brew install --cask infi9
```

Scoop (Windows):

```powershell
scoop bucket add moexx399 https://github.com/moexx399/scoop-bucket
scoop install moexx399/infi9
```

Or download an archive from the
[releases page](https://github.com/moexx399/infi9/releases), or build from
source (Go 1.26+):

```bash
go install github.com/moexx399/infi9/cmd/infi9@latest
```

Releases after v0.6.2 carry GitHub build provenance attestations for the
archives and `checksums.txt`. To check that a download was built by this
repository's release workflow:

```bash
gh attestation verify infi9_<version>_<os>_<arch>.tar.gz -R moexx399/infi9
```

## Quick start

Try it without a server:

```bash
infi9 --demo
```

Connect to an instance with a machine identity
([Universal Auth](https://infisical.com/docs/documentation/platform/identities/universal-auth)):

```bash
infi9 ctx add prod --host https://infisical.example.com --auth universal-auth --client-id <client-id>
infi9 login prod     # prompts for the client secret, stores it in the OS keyring, verifies it
infi9
```

Or skip the config entirely; infi9 reads the same variables as the Infisical
CLI and SDKs:

```bash
export INFISICAL_DOMAIN=https://eu.infisical.com
export INFISICAL_UNIVERSAL_AUTH_CLIENT_ID=... INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET=...
infi9
```

## Authentication

| `auth.method`    | Credential | Where it comes from |
|------------------|------------|---------------------|
| `universal-auth` | client ID + client secret | `clientId` in the config; secret from `INFISICAL_UNIVERSAL_AUTH_CLIENT_SECRET` or the OS keyring (`infi9 login`) |
| `oidc-auth`      | machine identity ID + a JWT from your OIDC provider | `identityId` in the config (or `INFISICAL_MACHINE_IDENTITY_ID`); JWT from `jwtFile` or `jwtCommand`, else `INFISICAL_JWT`, else the OS keyring (`infi9 login`) |
| `token`          | access token (Token Auth identity or user JWT) | `INFISICAL_TOKEN` or the OS keyring (`infi9 login`) |
| `infisical-cli`  | your user session | runs `infisical user get token --plain` (log in with `infisical login --domain <host>` first) |

Environment variables win over the keyring. Universal Auth tokens are renewed
by logging in again before they expire, and on a rejected token infi9 logs
in again once before reporting an error.

### Infisical CLI session

`infisical-cli` contexts reuse `infisical login`. The CLI (v0.45.21+) only
hands out a session to the instance that profile logged in to, so log in to
the context's host: `infisical login --domain https://infisical.example.com`.
With several CLI profiles (`infisical login --profile NAME`), infi9 picks the
one logged in to the context's host when the CLI's default profile is for
another instance; `auth.profile` (`--cli-profile`) or `INFISICAL_PROFILE`
chooses one explicitly. When the CLI refuses, infi9 says which instances your
profiles belong to; the CLI itself only prints "invalid token format".

### OIDC Auth

[OIDC Auth](https://infisical.com/docs/documentation/platform/identities/oidc-auth/general)
logs a machine identity in with a token from an OIDC provider: a Kubernetes
service account, GitHub Actions, GitLab CI, a cloud workload identity. Those
tokens are short-lived, so point the context at where a fresh one can be read
and infi9 reads it again on every login (it logs in again before the access
token expires, like Universal Auth):

```bash
# A Kubernetes pod (projected service account token, rotated by the kubelet)
infi9 ctx add cluster --host https://infisical.example.com --auth oidc-auth \
  --identity-id <identity-id> --jwt-file /var/run/secrets/tokens/infisical

# Any command that prints the JWT, run through the shell
infi9 ctx add gha --host us --auth oidc-auth --identity-id <identity-id> \
  --jwt-command 'curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://app.infisical.com" | jq -r .value'

infi9 login cluster   # nothing to store; checks that the login works
```

Without `--jwt-file`/`--jwt-command`, `infi9 login` prompts for a JWT and
stores it in the OS keyring, which only lasts as long as that token.
`jwtFile` expands `~` and `$VARS`; `jwtCommand` must finish within 30s, and
its stderr (never its output) is shown when it fails. A JWT that has already
expired is reported without calling Infisical. With no config file,
`INFISICAL_MACHINE_IDENTITY_ID` plus `INFISICAL_JWT` (the Infisical CLI's
variables) form the implicit `env` context.

The identity needs read access to the projects and environments you browse.
Permission errors are shown on the status line instead of failing the view.

## Usage

```
infi9 [--context NAME] [--project REF] [--env SLUG] [--path /a/b] [--refresh 30s]
infi9 --demo
infi9 ctx list | add NAME [flags] | use NAME | rm NAME
infi9 login [NAME] | logout [NAME]
```

### Commands

| Command | |
|---|---|
| `:ctx [NAME]` | contexts; with a name, switch |
| `:proj [NAME]` | projects; with a name/slug/ID, open it |
| `:env [SLUG]` | environments of the current project |
| `:sec [ENV:]/PATH` | jump straight to a folder, e.g. `:sec prod:/backend` |
| `:imp` | secret imports at the current path |
| `:tag` | project tags |
| `:cert`, `:app`, `:ca`, `:profile`, `:alert` | Certificate Manager views (current or first certificate project) |
| `:pam`, `:pf`, `:sessions` | PAM accounts, folders, sessions |
| `:help`, `:q` | help, quit |

### Keys

| Key | |
|---|---|
| `enter` | drill in (project → environments → folders/secrets → describe; certificate and PAM projects open on certificates / accounts) |
| `esc` | clear the filter, or go back |
| `/` | filter rows (regex, case-insensitive, `!` to invert) |
| `x` | reveal/hide a value (fetched on demand) |
| `c` | copy a value to the clipboard (the system clipboard is cleared after 30s if it still holds the value) |
| `d` | describe a secret (comment, tags, metadata, reminder, version, last actor) |
| `ctrl-e` | compare the key across all environments |
| `i` | imports at this path |
| `E` | export the visible secrets to `.env`, `.json` or `.yaml` (mode 0600, never overwrites) |
| `-` | parent folder |
| `1`-`9` | switch environment, same path |
| `ctrl-r` | reload |
| `?` | help |
| `ctrl-c` | quit |

Certificate Manager projects:

| Key | |
|---|---|
| `enter`, `d` | describe: subject, SANs, key and extended key usages, fingerprints, renewal |
| `p` | describe including the certificate PEM and chain (public data only) |
| `c` | copy the PEM + chain |
| `a` | applications; `enter` lists an application's certificates, `o` its profiles |
| `C` / `o` / `l` | CAs / profiles / alerts; `enter` on a CA or profile lists its certificates |

PAM projects:

| Key | |
|---|---|
| `enter`, `d` | describe an account: launch readiness, health checks, approval/MFA/reason/device guards |
| `s` | start a session (see below) |
| `f` | folders; `enter` lists a folder's accounts |
| `S` / `h` | all sessions / the selected account's session history; `enter` describes one |

### Starting a PAM session

`s` opens a short form (duration, reason, optional target host and local
port), then suspends infi9 and runs:

```
infisical pam access /<folder>/<account> --duration 1h [--reason ...] [--target ...] [--port ...] --domain <host>/api
```

The [Infisical CLI](https://infisical.com/docs/cli/overview) does the rest:
approval requests, MFA, device checks, the local proxy or shell, and
session recording. `Ctrl-C` ends the session and infi9 comes back.
Requirements:

- the `infisical` CLI on your `PATH` (or `auth.cliPath` in the context);
- `infisical login` done for that instance: the CLI connects as **your
  user**, whatever identity the infi9 context uses.

Accounts that cannot launch (for example no gateway) are refused up front,
and a reason is enforced when the account requires one. infi9 itself still
sends no write requests; the session is created by the CLI.

PAM in Infisical is a single project per organization that the server
creates the first time anyone calls a PAM endpoint. infi9 only calls those
endpoints after you open an existing PAM project, so browsing never
creates one. PAM's API is not in Infisical's published API reference; infi9
follows the routes the Infisical web app uses.

Copying uses the system clipboard when available, otherwise the terminal's
OSC 52 sequence (which works over SSH in most terminals).

## Operations

| Command | |
|---|---|
| `:find REGEX` | search key names and paths in every secret project and environment (metadata only) |
| `:diff` / `D` | compare the current folder (and below) across all environments: which keys are missing where; `v` then compares values by hash and throws them away, `m` hides rows that match |
| `:expiry` | certificates, CAs, universal-auth client secrets and your PAM grants expiring; `w` cycles 7/30/90/365 days |
| `:syncs` | secret syncs and certificate syncs in every project, failures first; `enter` shows the full error |
| `:rot` | secret rotations, failures and overdue first |
| `:dyn` / `y` | dynamic secrets at the current path; `enter` lists leases (never their credentials) |
| `:audit` | audit log of the last 7 days for the project (or the org with `p`); `n` loads older events; `enter` shows the event metadata |
| `:access` / `m` | users, groups and machine identities in a project with their roles (`*` = temporary); `r` roles; `enter` on an identity lists its client secrets |
| `:identities` | organization machine identities, last login and method; unused for 90 days are dimmed |
| `:approvals` / `A` | PAM access requests waiting for you: `a` approve, `r` reject (both ask for a comment; `esc` cancels). User logins only; Infisical refuses machine identities |
| `:keys` | KMS keys (KMS projects open here) |
| `:findings` | secret scanning findings, unresolved and severe first; `D` data sources (scanning projects open here) |
| `:pulse` | one screen: projects, expiring certificates, failed syncs and rotations, gateways, connections, open findings, active PAM sessions and approvals |
| `:gateways` | gateways and relays: unreachable (no heartbeat within TTL + 30s; relays: 1h) or never registered, failures first |
| `:connections` | app connections: failed credential rotation, unreachable gateway, and how many syncs/rotations using each one fail; `enter` describes (credentials are never read) |
| `:history` | recent places (project, env, folder) and commands; `enter` goes back there. `↑`/`↓` in the command bar recall earlier commands |

Mouse: click selects, double-click opens, the wheel scrolls, and clicking a
breadcrumb jumps back to it. `--no-mouse` or `mouse: false` leaves the mouse
to the terminal for native text selection.

Org-wide views (`:find`, `:syncs`, `:rot`, `:expiry`, `:pulse`) skip
projects the identity cannot read and say how many were skipped.

## Change requests

`:cr` (or `R` in a secrets view) lists secret change requests from approval
policies: open ones by default (`s` toggles all), with the number of
`+`creates, `~`updates and `-`deletes, approvals so far versus required, who
proposed it and the policy. `YOU` marks requests that wait for your review.
`:cr all` lists every secret project; inside a project it lists that one.

`enter` opens the diff: one row per key with the operation, whether the value
changes, comment and tag changes, and `stale` when the live secret changed
after the request was made. The server sends values with the request; infi9
hashes them to compare and drops them immediately. `v` fetches them again
and shows old and new values side by side (`v` again hides them; they are
also dropped when you leave the view). `a` approves and `r` rejects, each
asking for an optional comment (`esc` cancels). infi9 never merges: merging
applies the change, so it stays in the web app. Listing and reviewing need a
user login (Infisical refuses machine identities), and `--readonly` disables
reviewing.

## Kubernetes

`:k8s` lists the resources that use Infisical in the current kubeconfig
context, failures first: the [Infisical Kubernetes operator](https://infisical.com/docs/integrations/platforms/kubernetes/overview)'s
CRDs, [External Secrets Operator](https://external-secrets.io/latest/provider/infisical/)
resources backed by its Infisical provider, and [cert-manager](https://infisical.com/docs/documentation/platform/pki/guides/applications/k8s-cert-manager-acme)
issuers and certificates backed by Infisical PKI. `f` cycles between all of
them, operator only, External Secrets only and cert-manager only.

Infisical operator:

| Kind | API | |
|---|---|---|
| `InfisicalStaticSecret` | v1beta1 | syncs folders into Secrets/ConfigMaps (the new CRD) |
| `InfisicalStaticSecretPush` | v1beta1 | pushes Kubernetes Secrets into Infisical |
| `InfisicalDynamicSecretLease` | v1beta1 | keeps a dynamic secret lease in a Secret |
| `InfisicalAuth`, `InfisicalConnection` | v1beta1 | shared auth and instance address (`A` shows/hides them) |
| `InfisicalSecret`, `InfisicalPushSecret`, `InfisicalDynamicSecret` | v1alpha1 | legacy CRDs, marked deprecated with the replacement |

External Secrets Operator (only stores with `provider.infisical`, and what
uses them; stores for other providers are left out):

| Kind | |
|---|---|
| `SecretStore`, `ClusterSecretStore` | the Infisical project, environment and path (`secretsScope`), host and auth method (`A` shows/hides them) |
| `ExternalSecret`, `ClusterExternalSecret` | sync from an Infisical store into Secrets; they inherit the store's folder, so `o` and `K` work |
| `PushSecret` | pushes Secrets into an Infisical store (by name or label selector) |

cert-manager (only Infisical issuers, and certificates issued through them):

| Kind | |
|---|---|
| `Issuer`, `ClusterIssuer` (`infisical-issuer.infisical.com`) | the [Infisical PKI issuer](https://github.com/Infisical/infisical-issuer): application and profile |
| `Issuer`, `ClusterIssuer` (`cert-manager.io`, ACME) | ACME issuers whose server is an Infisical ACME directory (`…/api/v1/cert-manager/acme/…/directory`) |
| `Certificate` | `valid` with its expiry, `issuing`, `renewal overdue` (more than an hour past `renewalTime`), `expired`, or `failing` with cert-manager's message |

`STATUS` is `synced`, `failing` (a failed reconcile, with the operator's
message), `pending` (no status yet, or the spec changed and the operator
has not caught up) or `stale` (v1beta1 only: no successful sync for three
refresh intervals plus 5 minutes, so is the operator running?; the same
for External Secrets, except `refreshPolicy: CreatedOnce/OnChange`). For the legacy
CRDs, `LAST SYNC` shows how long the current state has lasted, because they
do not record sync times. Expired leases count as failing.
`enter` describes a resource with all its conditions, `o` opens its source
folder (or dynamic secret) in Infisical, and `K` in a secrets view lists only
the resources that sync that folder, including recursive sources of a parent
folder.

infi9 talks to the cluster through `kubectl`, so every kubeconfig auth
method (EKS, GKE, AKS, OIDC, exec plugins) works. It only ever runs
`kubectl get` on those custom resources, plus, for one namespace in
`:xray` and describe, its pods, Deployments/StatefulSets/DaemonSets
(metadata only), Ingresses and events. It never reads Kubernetes Secrets or
ConfigMaps (see [Secret change times](#secret-change-times) for the one
opt-in exception, which reads names and times only). CRDs that are not
installed are skipped, and the status line says which of the three is not
installed.

Describe (`enter`) also shows the resource's recent **events**: often the
real error (`403 Forbidden: identity … lacks read access`) is only there.
Kubernetes keeps events for about an hour.

![Describe with events](docs/k8s-events.png)

### Templates

Resources that render their target from a template are marked `→ template`
in the `INFISICAL` column. Describe (`enter`) shows a `TEMPLATE` section: the
Secret it renders, engine, type and merge policy, the variables it uses, its
`templateFrom` sources and each key's template. This covers ESO
`target.template` (on `ExternalSecret` and `ClusterExternalSecret`) and the
operator's `targets[].template` (and v1alpha1 `managedKubeSecretReferences`).

ESO does not have to read Infisical directly to count. An `ExternalSecret`
that reads a Secret written by an Infisical resource, through a
`kubernetes`-provider store or `templateFrom`, is listed too, with the
Infisical folder of that Secret (so `o` and `K` work). That covers the common
setup where the operator syncs a folder and ESO templates it into an app's
config.

### Namespace flowchart (`:xray`)

`:xray NAMESPACE` (or `t` on a resource in `:k8s`; `:xray` alone lists the
namespaces) draws everything Infisical-related in a namespace as a
left-to-right flowchart, Mermaid style, from where it comes from to the pods
that use it:

```
╭────────────────────╮    ╭────────────────────╮    ╭─────────────────────╮    ┌┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┐    ╭───────────────────────╮    ┌┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┐    ╔══════════════════════╗
│ Connection   ready │───▶│ Auth         ready │───▶│ StaticSecret synced │───▶┆ Secret              ┆───▶│ ExternalSecret synced │───▶┆ Secret             ┆───▶║ Deployment 2/2 ready ║
│ infisical-system/… │    │ api/infisical-auth │    │ api/api-gateway-env │    ┆ api/api-gateway-env ┆    │ api/gateway-config    │    ┆ api/gateway-config ┆    ║ api/gateway          ║
╰────────────────────╯    ╰────────────────────╯    │ api-gateway prod:/  │    └┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┘    │ template: 2 keys      │    └┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┘    ╚══════════════════════╝
                                                    ╰─────────────────────╯                               ╰───────────────────────╯
```

Each column is one step: the namespace's own resources plus what they come
from in other namespaces or at cluster scope (the connection, cluster stores
and issuers). Rounded boxes are Infisical, External Secrets and cert-manager
resources, dashed boxes are the Secrets and ConfigMaps they write (names
only; infi9 never reads them), double boxes are workloads. Borders and status
are colored by health; a Secret written by a failing resource is marked as
failing. The layout keeps chains on one row and routes long edges around the
boxes.

Arrow keys walk the chart (left/right follow the edges, up/down move within
a column); the selected box and its edges are highlighted and the view
scrolls to it, also with the mouse (click a box, wheel to scroll). `enter`
describes the selected resource, `o` opens its Infisical folder, `m` copies
the chart as Mermaid source (`flowchart LR`, failing/pending nodes classed)
for docs or a wiki, `e` writes it as an SVG file (`infi9-CONTEXT-NAMESPACE.svg`
in the working directory), and `v` switches to an indented tree view (narrow
terminals).

#### From the command line

`infi9 xray` prints the same chart and problem list to the terminal, without
the TUI and without Infisical credentials (it only needs kubectl access):

```sh
infi9 xray --namespace api            # or -n api, -namespace=api, or just: infi9 xray api
infi9 xray -n api --format tree       # indented tree, for narrow terminals
infi9 xray -n api | less -SR          # the flowchart is often wider than the terminal
infi9 xray -n api --format mermaid    # also: svg, json
infi9 xray                            # list the namespaces that use Infisical
```

`--kube-context` picks the cluster and `--color auto|always|never` controls
colors (off when piped, or with `NO_COLOR`). The exit code follows the
problems: 0 none (or notes only), 1 warnings, 2 critical, 3 error
(`--exit-zero` always exits 0), so it also works as a CI or pre-deploy check.

#### Problems

Below the chart, `:xray` lists what is wrong in the namespace as a whole,
worst first; `p` walks them, selecting each box. Boxes with problems show the
first one in place of their detail line, and describe lists all of them.

- **Failing resources** (critical) and pending or stale ones (warning): any
  Infisical, External Secrets or cert-manager resource in the chart that
  reports an error, with its message.
- **Missing Secrets** (critical): a pod can't start because a Secret or
  ConfigMap (or a key in one) is not found. The chart adds the missing Secret
  as a red box: either the Infisical resource meant to write it is failing,
  or nothing writes it at all (often a typo in the pod spec).
- **No reload** (warning): a workload reads a Secret that Infisical keeps
  refreshing into **environment variables** and nothing restarts it when the
  Secret changes, so it keeps the old values. infi9 looks for the operator's
  `secrets.infisical.com/auto-reload: "true"` annotation (Secrets the
  operator writes) and Stakater Reloader's annotations, and suggests the one
  that applies. Mounted files are not flagged: the kubelet updates them.
- **Old values** (warning): with [Secret change
  times](#secret-change-times) on, pods that started before a Secret they
  read into env last changed.
- **Unused** (note): a Secret written by an Infisical resource that no pod,
  Ingress or ExternalSecret in the namespace reads.

Ingresses using a Secret for TLS (e.g. from cert-manager) appear as
consumers too.

![Problems under the flowchart](docs/xray-problems.png)

#### Secret change times

Finding pods that run old values needs to know when each Secret changed.
That's the one thing infi9 can only learn from the Secret objects, so it is
off unless you set `kubernetes.secretMetadata: true`. infi9 then runs
`kubectl get secrets -n NS --show-managed-fields -o jsonpath=…`, and the
template prints only each Secret's name, creation time and managed-field
times; infi9 never receives the data. kubectl itself does download the
whole Secret from the API server, and your RBAC role needs `list` on
Secrets in that namespace.

Workloads come from the namespace's pods (grouped by Deployment,
StatefulSet, DaemonSet or Job) that use a Secret or ConfigMap in the chart
through env, envFrom, volumes or imagePullSecrets. infi9 decodes only those
references; everything else in the pod spec, including literal env values,
is discarded. Without permission to list pods the chart stops at the
Secrets.

### Several clusters

`:kctx` lists your kubeconfig contexts, with the health of the configured
clusters, and `enter` (or `:kctx NAME`) points `:k8s` and `:xray` at another
one. Clusters listed under `kubernetes.contexts` are also checked by
`:pulse` (one line each) and by the `kubernetes` report check, whose item
names then start with the context (`staging-gke: web/infisical-auth`). A
cluster that can't be reached is reported as skipped, not as a failure of
the whole check.

![Clusters](docs/kctx.png)

```yaml
kubernetes:
  enabled: true        # include the clusters in :pulse and in report/status
  context: prod-eks    # kubeconfig context (default: kubectl's current; also --kube-context)
  contexts:            # more clusters for :pulse and the report
    - staging-gke
  namespace: ""        # default: all namespaces
  kubectl: kubectl     # path to kubectl
  secretMetadata: false  # read Secret names and change times (never data): finds pods running old values
```

With `enabled: true`, `infi9 report` and `infi9 status` also run the
`kubernetes` check (failing resources are critical, pending or stale ones
warnings); otherwise name it explicitly: `infi9 status kubernetes`.
`--kube-context` limits the report to that one cluster.

## Reports and the tmux status bar

The same checks run without the UI:

```sh
infi9 report                       # all checks, human-readable
infi9 report syncs rotations       # only some checks
infi9 report --format json         # for scripts
infi9 report --window 14d --critical 3d expiry
```

Checks: `kubernetes` (operator, External Secrets and cert-manager resources using Infisical; see above),
`expiry` (certificates, CAs, universal-auth client secrets),
`syncs` (secret and certificate syncs), `rotations`, `findings` (unresolved
secret scanning findings), `gateways` (gateways and relays) and
`connections` (app connections). The exit code is the worst severity:
0 ok, 1 warning, 2 critical, 3 unknown (nothing could be checked), so cron
or CI can alert on it; `--exit-zero` turns that off. Projects the identity
cannot read are listed under NOTES instead of failing the run.

```cron
# Daily at 8: mail (or pipe to your alerting) only when something is wrong.
0 8 * * * infi9 report --context prod >/tmp/infi9.txt || mail -s "infisical: $(head -1 /tmp/infi9.txt)" ops@example.com </tmp/infi9.txt
```

`infi9 status` prints one short line for status bars: `infi9 ✗2 ⚠3`
(critical and warning counts), `infi9 ✓` when all is well, `infi9 ?` when
it cannot check (and `~` when it shows an older result because a refresh
failed). Results are cached for `--cache` (default 5m) in the user cache
directory, so a status bar polling every few seconds makes one set of API
calls per 5 minutes, and only one process refreshes at a time.

```tmux
# ~/.tmux.conf
set -g status-interval 60
set -g status-right-length 60
set -g status-right '#(infi9 status) %H:%M'
# one per environment, only some checks:
# set -g status-right '#(infi9 status --context prod --label prod syncs gateways) %H:%M'
```

`--format tmux` (the default) colors the counts with `#[fg=...]`; use
`--format plain` for other status bars (i3blocks, polybar, starship, …).

## Configuration

`~/.config/infi9/config.yaml` (or `$INFI9_CONFIG`; `%AppData%\infi9` on
Windows). `infi9 ctx add` writes it for you.

```yaml
currentContext: prod
refreshInterval: 0s       # auto-refresh the current view; 0 = off
clipboardClearAfter: 30s  # 0 = never clear
contexts:
  - name: prod
    host: https://infisical.example.com   # or "us" / "eu" for Infisical Cloud
    auth:
      method: universal-auth
      clientId: 7f9c...
      organizationSlug: acme              # optional
    project: api-gateway                   # optional: open this project at startup
    environment: prod                      # optional
    path: /                                # optional
    danger: true                           # header turns red
    tls:
      caFile: /etc/ssl/internal-ca.pem     # optional, for self-hosted
  - name: cloud-me
    host: us
    auth:
      method: infisical-cli
      profile: work                         # optional: Infisical CLI login profile
  - name: cluster
    host: https://infisical.example.com
    auth:
      method: oidc-auth
      identityId: 2c5b...
      jwtFile: /var/run/secrets/tokens/infisical   # or jwtCommand: "..."
```

No credentials are written to this file.

### Read-only, hotkeys, plugins and skins

```yaml
mouse: false              # keep native terminal text selection (also: --no-mouse)
cache:                    # remember project lists and key names (never values) between runs
  enabled: true           # makes startup and :find fast; ctrl-r always fetches fresh
  ttl: 10m                # default 5m; --no-cache ignores it for one run

readOnly: true            # disables approving/rejecting PAM requests (also: --readonly, or per context)
skin: dracula             # default, dracula, monokai, nord, solarized-dark (also: --skin)
colors:                   # override single slots: logo, border, title, row, ok, warn, error, cursor-bg, ...
  error: "#ff5555"

hotkeys:                  # run a command-bar line
  - key: shift-p          # x, shift-x, ctrl-x, alt-x, f1-f12
    command: pulse
  - key: f2
    command: sec prod:/backend

plugins:                  # run a program for the selection, like k9s plugins
  - name: Edit in vim via CLI
    key: ctrl-e
    scopes: [secrets]     # projects, environments, secrets, certificates, pam-accounts, diff, find, syncs, ... or all
    command: infisical
    args: [secrets, get, $INFI9_KEY, --env, $INFI9_ENV, --path, $INFI9_PATH, --projectId, $INFI9_PROJECT_ID]
    confirm: false        # ask before running
    background: false     # true: don't suspend infi9
```

Plugins get these variables (in `args` and the environment): `INFI9_CONTEXT`,
`INFI9_HOST`, `INFI9_PROJECT`, `INFI9_PROJECT_ID`, `INFI9_PROJECT_SLUG`,
`INFI9_ENV`, `INFI9_PATH`, `INFI9_VIEW`, `INFI9_ROW` (first column) and
`INFI9_ROW_ID`, plus `INFI9_KEY`/`INFI9_FOLDER` in secrets,
`INFI9_CERT_ID`/`INFI9_CERT_CN`/`INFI9_CERT_SERIAL` in certificates and
`INFI9_ACCOUNT`/`INFI9_ACCOUNT_ID` in PAM accounts. Secret values are never
passed.

### Files infi9 writes

All in the user cache directory (`~/.cache/infi9` on Linux,
`~/Library/Caches/infi9` on macOS), directories 0700 and files 0600:
`history.json` (recent places and commands), `report-*.json` (cached
`infi9 status` results: names of failing objects and error messages) and,
only with `cache.enabled`, `meta-*.json` (project lists, secret key names
and paths; never values). Delete the directory at any time.

## Screenshots

| | |
|---|---|
| ![Projects](docs/projects.png) | ![Compare](docs/compare.png) |
| ![Describe](docs/describe.png) | ![Revealed](docs/revealed.png) |
| ![Certificates](docs/certificates.png) | ![Certificate describe](docs/certificate-describe.png) |
| ![Applications](docs/applications.png) | ![PAM start session](docs/pam-start.png) |
| ![PAM accounts](docs/pam-accounts.png) | ![PAM sessions](docs/pam-sessions.png) |
| ![Pulse](docs/pulse.png) | ![Environment diff](docs/diff.png) |
| ![Expiring](docs/expiry.png) | ![Syncs](docs/syncs.png) |
| ![Find](docs/find.png) | ![Audit](docs/audit.png) |
| ![Access](docs/access.png) | ![Approvals](docs/approvals.png) |
| ![Findings](docs/findings.png) | ![Gateways](docs/gateways.png) |
| ![Connections](docs/connections.png) | ![History](docs/history.png) |
| ![Change requests](docs/changes.png) | ![Change diff](docs/change-diff.png) |
| ![Kubernetes](docs/k8s.png) | ![InfisicalStaticSecret](docs/k8s-describe.png) |
| ![cert-manager](docs/k8s-certmanager.png) | ![ExternalSecret](docs/k8s-eso-describe.png) |
| ![Namespace flowchart](docs/xray.png) | ![Template](docs/k8s-template.png) |

## License

Apache-2.0
