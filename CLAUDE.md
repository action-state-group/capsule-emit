# CLAUDE.md

Guidance for coding agents working on this repository. `AGENTS.md` is
different: it tells an agent how to *use* capsule-emit, and is part of the
product documentation. `go/CLAUDE.md` adds the Go module's own rules.

## Commands

Before every push: `scripts/check.sh`, the light run (repository lints plus what
the diff touches; "Before you push" in `CONTRIBUTING.md`). Pull request CI runs
the full suite, and `scripts/check.sh --full` runs it locally; the commands
below run one part.

```bash
# Python (repository root; Python 3.9 compatible)
pip install -e "./python[dev]"
(cd python && python -m pytest -q)
python -m ruff check --config python/pyproject.toml python .github examples commitment-conformance-vectors test-vectors docs rust
python -m pytest -q .github/test_release.py          # release helper
python -m unittest discover -s .github/tests          # consolidation and guard tests
python .github/messaging_guard.py .                   # forbidden repositioning phrases

# TypeScript (ts/). The tests read agent-action-capsule's corpus: check that
# repository out at the commit in ts/test/aac-pin.ts and point AAC_ROOT at it
# (default ../../agent-action-capsule), as ts.yml does.
npm ci && npm run format:check && npm run lint && npm run typecheck && npm test && npm run build

# Store core: Python (python-store/, Python 3.10+) and the cross-language shelf interlock
pip install -e ./python -e "./python-store[test]" && (cd python-store && python -m pytest -q)
python -m ruff check --config python-store/pyproject.toml python-store
scripts/store-interlock.sh   # Go, Python and Rust each write/continue/read one shelf; needs cargo, go, python with pip

# Go (go/): see go/CLAUDE.md
go vet ./... && go test ./...

# Rust (rust/, a workspace of capsule-emit, capsule-emit-artifact,
# capsule-emit-store and capsule-emit-store-interop). The artifact store's
# sqlite, mysql and postgres backends build only with their features; its MySQL
# tests need CAPSULE_STORAGE_TEST_MYSQL=127.0.0.1:3306 and its PostgreSQL tests
# CAPSULE_STORAGE_TEST_POSTGRES=127.0.0.1:5432 (a disposable database).
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked -p capsule-emit-artifact --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked -p capsule-emit   # alone, without the workspace's serde_json features
cargo test --locked -p capsule-emit-artifact --all-features
cargo test --locked -p capsule-emit-store --all-features
```

CI also runs hostname, leak and neutrality lints over public material, and
checks pinned vector sets against their `SHA256SUMS`.

## Layout

| Directory | Package |
|---|---|
| `python/` | PyPI `capsule-emit` |
| `ts/` | npm `@action-state-group/capsule-emit` |
| `go/` | `github.com/action-state-group/capsule-emit/go` |
| `go/store/` | the store core (record, shelf, book, request answering), a package of the Go module; its shared vectors are `go/store/testdata` |
| `python-store/` | PyPI `capsule-emit-store` (import `capsule_emit_store`), the store core's Python package |
| `rust/` | crates `capsule-emit`, `capsule-emit-artifact`, `capsule-emit-store` and the unpublished `capsule-emit-store-interop` |
| `docs/`, `examples/`, `skills/`, `flows/` | guides, runnable examples and the agent skill |
| `test-vectors/`, `commitment-conformance-vectors/` | pinned vector sets the tests read |

The implementations follow the Agent Action Capsule specification in
`action-state-group/agent-action-capsule`; use its canonicalization and
verification rather than reimplementing them.

## Rules

- Commits use conventional commit messages and a DCO sign-off
  (`git commit -s`). Do not add AI attribution trailers.
- New behavior needs tests in the same change, including error paths.
- Public material passes `messaging_guard.py`: describe what the package does,
  not how it repositions other products.

## Releases

Follow [RELEASING.md](RELEASING.md). In short: run **Release · Prepare**, merge
its pull request, and the Release · Tag workflow tags and publishes. Never
create release tags by hand, except `go/v*`, which an admin pushes, and a
crate's first version, which its crates.io owner publishes and tags as
RELEASING.md describes. Do not rename `publish-python.yml`,
`publish-python-store.yml`, `publish-ts.yml` or `publish-rust.yml`: the registries' trusted publishers name them, so
publishing breaks until the registry is updated first. `.github/release.py` is an identical copy shared
with the other action-state-group repositories; change it in all of them
together.
