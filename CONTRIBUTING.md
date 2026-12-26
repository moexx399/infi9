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

Each release is:

```bash
go run github.com/miniscruff/changie@v1.26.0 batch auto
go run github.com/miniscruff/changie@v1.26.0 merge
git commit -am "Release $(go run github.com/miniscruff/changie@v1.26.0 latest)"
git tag "$(go run github.com/miniscruff/changie@v1.26.0 latest)"
git push --follow-tags
```

The tag triggers `.github/workflows/release.yml`. It builds the binaries with
GoReleaser, then waits for approval of the `release` environment (open the run
in the Actions tab and choose **Review deployments**). Once approved, it attests
the files and publishes the GitHub release, with `.changes/<version>.md` as the
release notes.

If a job fails, re-run the failed jobs. That is safe at any point: nothing is
public until the last step, and a published release is left alone. GitHub allows
approvals and re-runs for 30 days; after that, release a new version. Published
releases can't be changed, so fix a bad one with a new version too.

[homebrew-tap](https://github.com/moexx399/homebrew-tap) and
[scoop-bucket](https://github.com/moexx399/scoop-bucket) check for new releases
every few hours and update themselves, so this repository needs no token for
them. To update them right away, run their **update packages** workflow. They
expect the current archive names, `checksums.txt` and attestations. Change the
description, homepage or dependencies of the packages in those repositories.

Running the workflow by hand on a branch builds a snapshot and attaches it to
the run.
