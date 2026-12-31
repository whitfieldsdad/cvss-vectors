#!/usr/bin/env bash
set -euo pipefail

git_dir=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
data_dir="${git_dir}/data"

cves_dir=${1:-}
if [ -z "$cves_dir" ]; then
    echo "Usage: $0 <path to CVEProject/cvelistV5>"
    exit 1
fi

# Extract all unique CVSS vectors
# - CVSS 4.0: data/cvss-4.0-vectors.txt
# - CVSS 3.1: data/cvss-3.1-vectors.txt
# - CVSS 3.0: data/cvss-3.0-vectors.txt
# - CVSS 2.0: data/cvss-2.0-vectors.txt
uv run --project "$git_dir" cvss-vectors extract-cvss-vectors "$cves_dir" --output-format=text --output-path="${data_dir}/cvss-vectors.txt"
uv run --project "$git_dir" cvss-vectors extract-cvss-vectors "$cves_dir" --one-file-per-version --output-format=text --output-path="$data_dir"

# Expand all unique CVSS 4.0 vectors
# - CVSS 4.0: data/cvss-4.0-vectors.json
# - CVSS 3.1: data/cvss-3.1-vectors.json
# - CVSS 3.0: data/cvss-3.0-vectors.json
# - CVSS 2.0: data/cvss-2.0-vectors.json
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/cvss-vectors.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-4.0-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/cvss-4.0-vectors.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-3.1-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/cvss-3.1-vectors.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-3.0-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/cvss-3.0-vectors.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-2.0-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/cvss-2.0-vectors.json"
