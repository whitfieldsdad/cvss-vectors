# Always rebuild, since the docs depend on the cvelistV5 clone, and docs is also a folder
.PHONY: docs

docs:
	uv sync --extra cli --group docs
	uv run quarto render docs/extracting-mappings-between-cves-and-cvss-vectors.qmd
