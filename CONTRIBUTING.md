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

Dependabot PRs for Go modules get a fragment pushed to their branch by
`.github/workflows/dependabot-changie.yml`. CI doesn't start by itself after
that push. Check the PR's changes, then choose **Approve workflows to run** in
its merge box. Without that, the required checks stay missing and the PR can't
be merged.

## Releasing

`main` only takes pull requests with green CI, so a release starts as one. From
an up-to-date `main`:

```bash
git switch main && git pull --ff-only
version=$(go run github.com/miniscruff/changie@v1.26.0 next auto)   # or: version=v1.2.3
git switch -c "release/$version"
go run github.com/miniscruff/changie@v1.26.0 batch "$version"
go run github.com/miniscruff/changie@v1.26.0 merge
git add .changes CHANGELOG.md
git commit -m "Release $version"
git push -u origin "release/$version"
gh pr create --base main --fill
```

The `release/` branch name exempts the PR from the changelog check. Wait for CI,
then merge the PR, before any other PR: changes merged in between would be
released without being in the notes. Then find the merge commit on `main`:

```bash
version=v1.2.3   # the version you just merged
commit=$(gh pr view "release/$version" --json mergeCommit --jq .mergeCommit.oid)
git fetch origin main
gh run list --commit "$commit"
```

Once CI is green on that commit, tag it and push only the tag:

```bash
git tag "$version" "$commit"
git push origin "$version"
```

Never tag the commit on the release branch or an older commit.

The tag triggers `.github/workflows/release.yml`. It stops if the tagged commit
isn't on `main`. Tags can't be moved or deleted, so release a new version if that
happens. Otherwise it builds the binaries with GoReleaser, then waits for approval
of the `release` environment (open the run in the Actions tab and choose **Review
deployments**). Once approved, it attests the files and publishes the GitHub
release, with `.changes/<version>.md` as the release notes.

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
