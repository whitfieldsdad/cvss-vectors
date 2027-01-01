#!/usr/bin/env bash
set -euo pipefail

git_dir=$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
data_dir="${git_dir}/data"

cves_dir=${1:-}
if [ -z "$cves_dir" ]; then
    echo "Usage: $0 <path to CVEProject/cvelistV5>"
    exit 1
fi

# Extract mappings between CVE to CVSS vectors (TODO: do this, but in a different repository)
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --output-path="${data_dir}/cve-to-cvss-vectors.json"
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --cvss-version=2.0 --output-path="${data_dir}/cve-to-cvss-2.0-vectors.json"
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --cvss-version=3.0 --output-path="${data_dir}/cve-to-cvss-3.0-vectors.json"
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --cvss-version=3.1 --output-path="${data_dir}/cve-to-cvss-3.1-vectors.json"
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --cvss-version=4.0 --output-path="${data_dir}/cve-to-cvss-4.0-vectors.json"

# Extract mappings between CVEs and expanded CVSS vectors (TODO: do this, but in a different repository)
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --expand --hyphenate-metric-values --output-path="${data_dir}/cves-to-expanded-cvss-vectors.json"
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --cvss-version=2.0 --expand --hyphenate-metric-values --output-path="${data_dir}/cves-to-expanded-cvss-2.0-vectors.json"
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --cvss-version=3.0 --expand --hyphenate-metric-values --output-path="${data_dir}/cves-to-expanded-cvss-3.0-vectors.json"
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --cvss-version=3.1 --expand --hyphenate-metric-values --output-path="${data_dir}/cves-to-expanded-cvss-3.1-vectors.json"
#uv run --project "$git_dir" cvss-vectors extract-cve-to-cvss-mappings "$cves_dir" --cvss-version=4.0 --expand --hyphenate-metric-values --output-path="${data_dir}/cves-to-expanded-cvss-4.0-vectors.json"

# Extract all unique CVSS vectors
# - CVSS 4.0: data/cvss-4.0-vectors.txt
# - CVSS 3.1: data/cvss-3.1-vectors.txt
# - CVSS 3.0: data/cvss-3.0-vectors.txt
# - CVSS 2.0: data/cvss-2.0-vectors.txt
uv run --project "$git_dir" cvss-vectors extract-cvss-vectors "$cves_dir" --output-path="${data_dir}/cvss-vectors.txt"
uv run --project "$git_dir" cvss-vectors extract-cvss-vectors "$cves_dir" --one-file-per-version --output-format=text --output-path="$data_dir"

# Sort the vectors so that the files only change when the vectors do
for path in "$data_dir"/cvss-vectors.txt "$data_dir"/cvss-{2.0,3.0,3.1,4.0}-vectors.txt; do
    LC_ALL=C sort -o "$path" "$path"
done

# Expand all unique CVSS vectors
# - CVSS 4.0: data/expanded-cvss-4.0-vectors.json
# - CVSS 3.1: data/expanded-cvss-3.1-vectors.json
# - CVSS 3.0: data/expanded-cvss-3.0-vectors.json
# - CVSS 2.0: data/expanded-cvss-2.0-vectors.json
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/expanded-cvss-vectors.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-4.0-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/expanded-cvss-4.0-vectors.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-3.1-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/expanded-cvss-3.1-vectors.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-3.0-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/expanded-cvss-3.0-vectors.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-2.0-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --output-file="${data_dir}/expanded-cvss-2.0-vectors.json"

# Expand all unique CVSS vectors (drop undefined metrics)
# - CVSS 4.0: data/expanded-cvss-4.0-vectors-no-undefined.json
# - CVSS 3.1: data/expanded-cvss-3.1-vectors-no-undefined.json
# - CVSS 3.0: data/expanded-cvss-3.0-vectors-no-undefined.json
# - CVSS 2.0: data/expanded-cvss-2.0-vectors-no-undefined.json
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --drop-not-defined --output-file="${data_dir}/expanded-cvss-vectors-no-undefined.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-4.0-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --drop-not-defined --output-file="${data_dir}/expanded-cvss-4.0-vectors-no-undefined.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-3.1-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --drop-not-defined --output-file="${data_dir}/expanded-cvss-3.1-vectors-no-undefined.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-3.0-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --drop-not-defined --output-file="${data_dir}/expanded-cvss-3.0-vectors-no-undefined.json"
uv run --project "$git_dir" cvss-vectors expand --input-file="${data_dir}/cvss-2.0-vectors.txt" --lowercase-metric-values --hyphenate-metric-values --drop-not-defined --output-file="${data_dir}/expanded-cvss-2.0-vectors-no-undefined.json"
