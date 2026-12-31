# Developing cvss-vectors

Requires Python 3.12 or newer. Run these commands from the root of the project.

## Setup

Use one of the following options. Each one creates an editable install in a virtual environment, so changes to the source code take effect immediately. Reinstall after changing dependencies or entry points in `pyproject.toml`.

The `cli` extra is required by the `cvss-vectors` command and its tests.

### uv

```sh
uv sync --extra cli
uv run cvss-vectors --help
```

### Poetry

```sh
poetry install --extras cli
poetry run cvss-vectors --help
```

### pip

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[cli]' 'pytest>=8.0'
cvss-vectors --help
```

## Running the tests

```sh
uv run pytest        # uv
poetry run pytest    # Poetry
pytest               # pip, with the virtual environment active
```

## Building the docs

[docs/extracting-mappings-between-cves-and-cvss-vectors.md](docs/extracting-mappings-between-cves-and-cvss-vectors.md) is generated from the `.qmd` file next to it. Edit the `.qmd` file, not the `.md` file, then render it and commit both.

This requires [uv](https://docs.astral.sh/uv/), [Quarto](https://quarto.org/docs/get-started/) and a local clone of [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5). Every CVE record is read, so update the clone first to get the latest counts.

```sh
make docs
```

The clone is expected at `~/src/CVEProject/cvelistV5`. To use another location:

```sh
make docs CVELISTV5_PATH=/path/to/cvelistV5
```
