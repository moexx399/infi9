# Contributing

## Development

```bash
go test ./...        # unit tests + TUI tests on a simulated screen
go run ./cmd/infi9 --demo
```

TUI tests drive the app through `tcell.SimulationScreen` against
`infisical.Fake`. Set `INFI9_SNAPSHOT_DIR=/some/dir` to have them write HTML
snapshots of the screen (used for the README screenshots).

infi9 is read-only by design. `internal/infisical.API` must only read; the
only state-changing calls (approving/rejecting a PAM access request or a
secret change request; never merging) live on the separate `Writer`
interface, never retry, always ask the user first and are disabled by
read-only mode. Adding another write needs a
deliberate decision. Never add calls that read private keys, KMS key
material, PAM credentials or dynamic secret lease credentials.

## Changelog

Every user-visible change needs a [changie](https://changie.dev) fragment:

```bash
go run github.com/miniscruff/changie@v1.26.0 new
```

CI fails pull requests without one unless they carry the `skip-changelog`
label.

## Releasing

Pushing a `v*` tag runs `release.yml`: GoReleaser publishes the GitHub
release, the Homebrew cask (`moexx399/homebrew-tap`) and the Scoop manifest
(`moexx399/scoop-bucket`), using the `HOMEBREW_TAP_GITHUB_TOKEN` secret
(contents:write on both repos). Running the workflow by hand builds a
snapshot instead. Each release is:

```bash
go run github.com/miniscruff/changie@v1.26.0 batch auto
go run github.com/miniscruff/changie@v1.26.0 merge
git commit -am "Release $(go run github.com/miniscruff/changie@v1.26.0 latest)"
git tag "$(go run github.com/miniscruff/changie@v1.26.0 latest)"
git push --follow-tags
```
