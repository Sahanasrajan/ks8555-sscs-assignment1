# Rekor Transparency Log Verifier

[![CI](https://github.com/Sahanasrajan/ks8555-sscs-assignment1/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Sahanasrajan/ks8555-sscs-assignment1/actions/workflows/ci.yml)
[![CD](https://github.com/Sahanasrajan/ks8555-sscs-assignment1/actions/workflows/cd.yml/badge.svg)](https://github.com/Sahanasrajan/ks8555-sscs-assignment1/actions/workflows/cd.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Sahanasrajan/ks8555-sscs-assignment1/badge)](https://scorecard.dev/viewer/?uri=github.com/Sahanasrajan/ks8555-sscs-assignment1)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/PROJECT_ID/badge)](https://www.bestpractices.dev/projects/PROJECT_ID)

A command-line tool that verifies software artifacts against the public
[Sigstore Rekor](https://rekor.sigstore.dev) transparency log. Built for
NYU CS-GY 9223 Software Supply Chain Security.

It can:

- **Fetch the latest checkpoint** (tree ID, tree size, root hash) from Rekor.
- **Verify inclusion**: check an artifact's signature against the certificate
  in its Rekor entry, then verify the Merkle inclusion proof for that entry.
- **Verify consistency**: prove that an older checkpoint is a prefix of the
  current log, i.e. that the log has only been appended to.

## Installation

Requires Python 3.11+ and [Poetry](https://python-poetry.org/).

```bash
git clone https://github.com/Sahanasrajan/ks8555-sscs-assignment1.git
cd ks8555-sscs-assignment1
poetry install
```

## Usage

```bash
# Print the latest checkpoint (add -d to also save it to checkpoint.json)
poetry run rekor-monitor -c

# Verify that an artifact is signed and included in the log
poetry run rekor-monitor --inclusion <log-index> --artifact artifact.md

# Verify a previous checkpoint is consistent with the latest one
poetry run rekor-monitor --consistency \
    --tree-id <tree-id> --tree-size <tree-size> --root-hash <root-hash>
```

Any verification failure prints the reason and exits with status code 1.

## Development

Install the git hooks once after cloning:

```bash
poetry run pre-commit install
```

Run the checks before opening a pull request:

```bash
poetry run ruff format .                          # format
poetry run ruff check .                           # lint
poetry run mypy python_rekor_monitor              # type check
poetry run bandit -r . -c pyproject.toml          # security scan
poetry run pytest                                 # tests + coverage report
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the contribution workflow and
[SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## CI/CD

- **CI** (`.github/workflows/ci.yml`) runs on every pull request to `main` and on
  every push to `main`: `ruff format --check`, `ruff check`, `bandit`,
  `trufflehog` secret scanning, and `pytest` with a coverage report.
- **CD** (`.github/workflows/cd.yml`) runs when a `v*` tag is pushed. It builds the
  wheel and sdist with Poetry, generates a CycloneDX SBOM with `cyclonedx-py`,
  attests both the build provenance and the SBOM, and publishes a GitHub Release.
- **Scorecard** (`.github/workflows/scorecard.yml`) runs weekly and on pushes to
  `main`, and keeps the Scorecard badge up to date.

To cut a release, bump `version` in `pyproject.toml`, merge to `main`, then:

```bash
git tag "v$(poetry version -s)"
git push origin "v$(poetry version -s)"
```

Verify a downloaded release artifact with the GitHub CLI:

```bash
gh attestation verify python_rekor_monitor_ks8555-<version>-py3-none-any.whl --repo Sahanasrajan/ks8555-sscs-assignment1
```

## License

[MIT](LICENSE)
