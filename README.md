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

- **Three project types.** Secrets Management (environments, folders,
  secrets), Certificate Manager (certificates, applications, CAs, profiles,
  alerts) and Privileged Access Manager (accounts, folders, sessions).
- **Start PAM sessions.** `s` on a PAM account hands the terminal to the
  official `infisical pam access` command, like k9s does with `kubectl exec`.
- **Read-only.** infi9's API client contains no create, update or delete
  calls at all, and no call that reads certificate private keys or PAM
  credentials. The one POST it sends is Infisical's certificate search,
  which only reads. Starting a PAM session is delegated to the Infisical
  CLI.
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

Releases are not published yet. Build from source (Go 1.26+):

```bash
go install github.com/moexx399/infi9/cmd/infi9@latest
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
| `token`          | access token (Token Auth identity or user JWT) | `INFISICAL_TOKEN` or the OS keyring (`infi9 login`) |
| `infisical-cli`  | your user session | runs `infisical user get token --plain` (log in with `infisical login` first) |

Environment variables win over the keyring. Universal Auth tokens are renewed
by logging in again before they expire, and on a rejected token infi9 logs
in again once before reporting an error.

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
```

No credentials are written to this file.

## Screenshots

| | |
|---|---|
| ![Projects](docs/projects.png) | ![Compare](docs/compare.png) |
| ![Describe](docs/describe.png) | ![Revealed](docs/revealed.png) |
| ![Certificates](docs/certificates.png) | ![Certificate describe](docs/certificate-describe.png) |
| ![Applications](docs/applications.png) | ![PAM start session](docs/pam-start.png) |
| ![PAM accounts](docs/pam-accounts.png) | ![PAM sessions](docs/pam-sessions.png) |

## License

Apache-2.0
