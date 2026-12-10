<!-- SPDX-License-Identifier: Apache-2.0 -->
# Releasing

The Python, Python store, TypeScript and Rust packages release the same way. A release is a
merged version bump: you choose the bump, review it as a pull request, and
merging it tags and publishes. The packages are listed in
[`.github/releases.json`](.github/releases.json), which
[`.github/release.py`](.github/release.py) reads.

| Package | Manifest | Tag | Publisher | Environment |
|---|---|---|---|---|
| `python` | `python/pyproject.toml` | `python/v<version>` | `publish-python.yml` | `pypi` (tag rule `python/v*`) |
| `python-store` | `python-store/pyproject.toml` | `python-store/v<version>` | `publish-python-store.yml` | `pypi` (tag rule `python-store/v*`) |
| `ts` | `ts/package.json` and `ts/package-lock.json` | `ts/v<version>` | `publish-ts.yml` | `npm` (tag rule `ts/v*`) |
| `crates/capsule-emit` | `rust/capsule-emit/Cargo.toml` and `rust/Cargo.lock` | `crates/capsule-emit-v<version>` | `publish-rust.yml` | `crates-io` (tag rule `crates/*-v*`) |
| `crates/capsule-emit-artifact` | `rust/capsule-emit-artifact/Cargo.toml` and `rust/Cargo.lock` | `crates/capsule-emit-artifact-v<version>` | `publish-rust.yml` | `crates-io` (tag rule `crates/*-v*`) |

The prefix is only on the Git tag. The registry version stays plain (`0.9.1`).

## Cutting a release

1. **Prepare.** Run [Release · Prepare](https://github.com/action-state-group/capsule-evidence/actions/workflows/prepare-release.yml)
   on `main`, choosing the package and `patch`, `minor` or `major`. It raises
   the version from the current one, commits the bump with a sign-off, and
   pushes `release/<package>-v<version>` (slashes in the package name become
   dashes, e.g. `release/crates-capsule-emit-v0.0.15`).
2. **Review.** Open the pull request from the link in the run summary. Open it
   yourself: a pull request opened by the workflow would not start CI. Add the
   CHANGELOG entry on the same branch if it is not in yet.
   Pull requests run only the fast checks, and these workflows run nightly and
   on `main`, after the tag is cut on the merge. So before merging, run each
   on the release branch with
   `gh workflow run <file> --ref <the release branch>`: Producer
   interoperability (`producer-interop.yml`), Clean-room install
   (`clean-room-install.yml`), Artifact store interlock
   (`artifact-interlock.yml`), TypeScript CI (`ts.yml`, for Node 22) and
   Rust CI (`rust.yml`, for macOS). Merge only when all pass on the branch's
   current head; run them again after any push to the branch, including an
   update from `main`.
3. **Merge.** [Release · Tag](https://github.com/action-state-group/capsule-evidence/actions/workflows/tag-release.yml)
   runs on the merge. For each package whose version changed it creates the
   tag and GitHub Release on the merge commit and dispatches the package's
   publisher on that tag.
4. **Publish.** The publisher checks that the tag is the package's prefix plus
   its manifest version and that the commit is on `main`, then uploads through
   OIDC trusted publishing from its environment. Confirm the run and the new
   version on the registry.

Bumping a version by hand in any pull request releases it the same way when it
merges, so run the same workflows on its branch and merge only when they pass
on the branch's current head; run them again after any push to the branch,
including an update from `main`.

TypeScript versions up to 0.3.0 were published from the former
capsule-emit-ts repository and have no commit here. `publish-ts.yml` refuses
any version npm already has, so every TypeScript release is a new version.

If a publish fails after the tag exists:

- **A transient or configuration failure** (registry outage, trusted publisher
  or environment settings): fix it and re-run the failed publisher run. If npm
  or crates.io already accepted the version, the re-run stops there: the
  version is released.
- **A defect in the code or the workflow:** a re-run uses the tagged commit
  again, so a fix merged to `main` does not reach it. Release the fix as a new
  version.
- **Release · Tag failed before dispatching** (no publisher run exists): re-run
  the Release · Tag run. It accepts a tag and GitHub Release it already created on
  the same commit and dispatches the publisher again.

## Safeguards

- **Guard.** `release.py check` refuses a tag from another package, a version
  that differs from the manifest, and a commit that is not on `main`.
  `publish-rust.yml` additionally checks the crate list, the `Cargo.toml`
  version, crates.io availability and crate metadata; `publish-ts.yml` runs the
  MySQL suite and a packed-consumer check before uploading.
- **Environments.** `pypi`, `npm` and `crates-io` accept deployments only from
  their tag patterns, so a job started from a branch or another tag cannot
  upload.
- **Tags.** The `release tags` ruleset lets only admins move or delete tags.
  Creating `go/v*` tags is also admin-only, because a Go release is the pushed
  tag itself, with no workflow in between.

## Go

The module is `github.com/action-state-group/capsule-emit/go`. An admin pushes
`go/v<version>`; the version is fetchable as soon as the tag exists, so a bad
release can only be withdrawn with a `retract` directive in a later version.
CI on `main` covers the module's tests.

## Registry configuration

Each registry's trusted publisher names this repository, the publisher
workflow file and its environment:

| Registry | Package | Workflow | Environment |
|---|---|---|---|
| PyPI | `capsule-emit` | `publish-python.yml` | `pypi` |
| PyPI | `capsule-emit-store` | `publish-python-store.yml` | `pypi` |
| npm | `@action-state-group/capsule-emit` | `publish-ts.yml` | `npm` or blank |
| crates.io | `capsule-emit` | `publish-rust.yml` | `crates-io` |
| crates.io | `capsule-emit-artifact` | `publish-rust.yml` | `crates-io` |

crates.io offers Trusted Publishing only for a crate that exists, so a crate's
first version is published by hand by one of its crates.io owners.
`capsule-emit-artifact` 0.0.1 is that case. Its manifest was on `main` at
0.0.1 before its `releases.json` entry, so merging the entry tags and
dispatches nothing. An owner runs `cargo publish --locked -p
capsule-emit-artifact` from `rust/` at the merge commit, pushes
`crates/capsule-emit-artifact-v0.0.1` on that commit, and configures the
Trusted Publisher. Pushing the tag starts `publish-rust.yml`, whose check
stops at "already on crates.io": that failure is expected, and the run is not
re-run. `capsule-emit` depends on this crate, so no `capsule-emit` version
after 0.0.8 can publish before it.

PyPI offers a pending trusted publisher for a project that does not exist yet,
so `capsule-emit-store`'s first version needs no hand upload. Before its
version PR merges, a PyPI account holder adds a pending publisher for the
project name `capsule-emit-store` (owner `action-state-group`, repository
`capsule-evidence`, workflow `publish-python-store.yml`, environment `pypi`),
and a repository admin adds the tag rule `python-store/v*` to the `pypi`
environment. Release · Prepare cannot raise the `0.0.1.dev0` manifest, so the
first release is a version PR that sets `version = "0.0.1"` by hand. A
`capsule-emit` release that widens the store's `capsule-emit` ceiling lands
first or in the same pull request, so the store's first release accepts the
`capsule-emit` published with it.

Later artifact versions go through the flow above, with one addition: Release
· Prepare raises only the artifact crate's own manifest, so on the same branch
raise the four `capsule-emit-artifact` requirements that depend on it to the
new version (a 0.0.x requirement matches only that exact version): the two in
`rust/capsule-emit/Cargo.toml`, one in `rust/capsule-emit-store/Cargo.toml`
and one in `rust/capsule-emit-store-interop/Cargo.toml`.

Renaming a publisher workflow breaks publishing until the registry is updated
first. No registry token is stored in this repository. Historical tags and
published versions keep their original layouts.

Renaming the repository breaks publishing too. The repository is
`action-state-group/capsule-evidence` (formerly `capsule-emit`); the package
names are unchanged. A registry owner sets the repository name in the trusted
publisher of each row of the table above to `capsule-evidence`, keeping the
workflow and environment (on npm, "Allowed actions" must include
`npm publish`). For this rename, merge no version bump until every owner has
confirmed and `ts/package.json` on `main` names `capsule-evidence` in
`repository.url` (npm checks it): Release · Tag would tag the bump and start a
publish that fails. No repository in the organization may take the name
`capsule-emit` again: that would break the Go module path
`github.com/action-state-group/capsule-emit/go` and every old link, which
resolve only through GitHub's rename redirect.
