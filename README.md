# nessus-stripper

Merge Nessus `.nessus` exports into one file and strip out "dead" hosts — hosts that answered discovery and little else.

## Features

- **Recursive discovery** — finds every `*.nessus` file in the current directory and below, skipping its own previous output.
- **Host merging** — hosts found in several scans are combined instead of replaced. Findings are unioned on `(pluginID, port, protocol)`; where two scans report the same finding, the more recent scan wins (judged by `HOST_START_TIMESTAMP` / `HOST_END_TIMESTAMP`).
- **Dead host pruning** — optionally removes hosts holding only a handful of informational findings, mirroring the manual "select and delete" workflow from the Nessus web UI.
- **Safe by default** — hosts with any real (non-informational) finding are protected unless you explicitly opt in, and `--dry-run` lets you preview the pruning without writing a pruned file.
- **Zero dependencies** — pure Python standard library.

## Installation

### pipx (recommended)

[pipx](https://pipx.pypa.io/) installs the CLI in an isolated environment and puts `nessus-stripper` on your `PATH`.

```sh
# from PyPI (once published)
pipx install nessus-stripper

# straight from GitHub
pipx install git+https://github.com/Tim-Hoekstra/nessus-stripper.git

# or from a local clone
git clone https://github.com/Tim-Hoekstra/nessus-stripper.git
cd nessus-stripper
pipx install .
```

Upgrade or remove later with:

```sh
pipx upgrade nessus-stripper
pipx uninstall nessus-stripper
```

### pip

```sh
pip install git+https://github.com/Tim-Hoekstra/nessus-stripper.git
```

### From source, without installing

```sh
git clone https://github.com/Tim-Hoekstra/nessus-stripper.git
cd nessus-stripper
python3 -m pip install .
# or run in place
PYTHONPATH=src python3 -c "import nessus_stripper; nessus_stripper.main()" --help
```

Requires Python 3.8+. When running from source, use `pipx install .` (which uses the package entry point) rather than calling the file directly.

## Usage

Run `nessus-stripper` in a directory that contains your `.nessus` files (subdirectories are scanned recursively). By default it merges them into `nessus_stripped.nessus`.

```sh
nessus-stripper                            # merge only
nessus-stripper --prune                    # prune at the defaults (1 level, 2 findings)
nessus-stripper --prune 1 2                # same, stated explicitly
nessus-stripper --prune 2 5                # looser: 2 levels, up to 5 findings
nessus-stripper --prune 1 3 --dry-run      # preview without removing
nessus-stripper --prune --max-findings 5   # equivalent long form
nessus-stripper --prune -o client.nessus   # write somewhere else
```

### Options

| Option | Description |
| --- | --- |
| `-o FILE`, `--output FILE` | Output file (default: `nessus_stripped.nessus`) |
| `--prune [LEVELS FINDINGS]` | Remove hosts that reported almost nothing. Optionally give the two thresholds inline, e.g. `--prune 1 2` |
| `--severity-levels N` | Prune hosts spanning `N` severity levels **or fewer** (default: `1`) |
| `--max-findings N` | Prune hosts holding `N` findings **or fewer** (default: `2`) |
| `--prune-with-findings` | Also prune hosts holding real (non-informational) findings |
| `--dry-run` | With `--prune`, report what would be removed but write the unpruned file |
| `--version` | Show version and exit |

### Pruning dead hosts

`--prune` removes hosts that reported almost nothing. This is the scripted equivalent of selecting them in the Nessus web UI and hitting delete.

A host is pruned when it spans **LEVELS severity levels or fewer**, and holds **FINDINGS findings or fewer**. Both thresholds are inclusive upper bounds — a host is dead if it falls at or below them.

The defaults (1 level, 2 findings) mean "one severity bucket holding no more than two findings", the same test as `dataCount <= 2` in the Nessus browser console. Raise `FINDINGS` to prune more aggressively: `--prune 1 5` drops hosts with up to five informational findings.

Hosts holding a real finding are never pruned unless you pass `--prune-with-findings`, however loose the thresholds get. Dead hosts are always counted and reported, even without `--prune`.

## How merging works

- The first file (alphabetically) is the base: its report name and policy carry into the output.
- Hosts are matched by their `ReportHost` `name`. Missing host properties are filled in from later scans; on conflicts the scan with the newer timestamp wins.
- Findings are keyed on `pluginID`, `port`, and `protocol`. Multiple items sharing a key are treated as one unit, so a fresher scan replaces the whole group and duplicate items from legitimate scan behaviour survive intact.
- Records without a scan timestamp are treated as oldest.

## Releasing

1. Bump `version` in `pyproject.toml` (and `__version__` in `src/nessus_stripper/__init__.py`).
2. Commit, then tag and push:

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

3. The `Release` workflow checks the tag matches the package version, builds the sdist/wheel, publishes to PyPI, and creates a GitHub Release with the artifacts attached.

Publishing uses PyPI Trusted Publishing (GitHub Actions OIDC) — no API tokens are stored in the repo. It relies on a PyPI *publisher* pointing at `release.yml` in the `pypi` environment, and a matching `pypi` environment in the repository settings.

## Development

```sh
git clone https://github.com/Tim-Hoekstra/nessus-stripper.git
cd nessus-stripper
pipx install --editable .
nessus-stripper --help
```

## License

[MIT](LICENSE) © Tim Hoekstra
