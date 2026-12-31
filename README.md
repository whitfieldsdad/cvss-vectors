# cvss-vectors

Converts CVSS 2.0, 3.0, 3.1, and 4.0 vectors into dictionaries.

Wraps [RedHatProductSecurity/cvss](https://github.com/RedHatProductSecurity/cvss).

> This project is experimental, so its options and output may change.

## Features

- Expand CVSS vectors into dictionaries
- Serialize those dictionaries into various output formats (JSON, JSONL, YAML, CSV, Parquet, Markdown)
- [Extract unique CVSS vectors](#extract-unique-cvss-vectors-from-a-local-copy-of-cveproject-cvelistv5) from a local copy of [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5)

## Installation

Requires Python 3.12 or newer. This project isn't published to PyPI, so install it directly from GitHub.

### Command line tool

To make the `cvss-vectors` command available everywhere, use [uv](https://docs.astral.sh/uv/):

```sh
uv tool install 'cvss-vectors[cli] @ git+https://github.com/whitfieldsdad/cvss-vectors.git'
```

Or [pipx](https://pipx.pypa.io/):

```sh
pipx install --python python3.12 'cvss-vectors[cli] @ git+https://github.com/whitfieldsdad/cvss-vectors.git'
```

If the command isn't found afterwards, run `uv tool update-shell` or `pipx ensurepath`, then restart your shell.

### Python library

To add `cvss_vectors` to your own project, use uv:

```sh
uv add 'cvss-vectors @ git+https://github.com/whitfieldsdad/cvss-vectors.git'
```

Or [Poetry](https://python-poetry.org/):

```sh
poetry add 'git+https://github.com/whitfieldsdad/cvss-vectors.git'
```

Or pip:

```sh
pip install 'cvss-vectors @ git+https://github.com/whitfieldsdad/cvss-vectors.git'
```

To work on the project itself, see [DEVELOPERS.md](DEVELOPERS.md).

## Usage (command line)

Throughout this guide, the following commands are considered equivalent:

```sh
cvss-vectors
uv run cvss-vectors
poetry run cvss-vectors
```

To set the output format:

```sh
--output-format=json
--output-format=jsonl
--output-format=yaml
--output-format=csv
--output-format=parquet
--output-format=markdown
```

### Extract unique CVSS vectors from a local copy of [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5)

[CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) is a repository of CVE records in [CVE Record format](https://github.com/CVEProject/cve-schema/blob/main/README.md) with one record per vulnerability.

To shallow clone the repository:

```sh
git clone https://github.com/CVEProject/cvelistV5.git ~/src/CVEProject/cvelistV5 --depth=1
```

> As of 2026-12-31 CVEProject/cvelistV5 includes 457,076 vulnerabilities in CVE Record format with one JSON file per vulnerability.

To generate a single text file containing all unique CVSS vectors (i.e. CVSS 2.0, 3.0, 3.1, and 4.0 vectors):

```sh
cvss-vectors extract-cvss-vectors ~/src/CVEProject/cvelistV5 -o unique_vectors.txt
```

To generate separate text files for each CVSS version:

```sh
cvss-vectors extract-cvss-vectors ~/src/CVEProject/cvelistV5 --cvss-version=4.0 -o unique-cvss-4-0-vectors.txt
cvss-vectors extract-cvss-vectors ~/src/CVEProject/cvelistV5 --cvss-version=3.1 -o unique-cvss-3-1-vectors.txt
cvss-vectors extract-cvss-vectors ~/src/CVEProject/cvelistV5 --cvss-version=3.0 -o unique-cvss-3-0-vectors.txt
cvss-vectors extract-cvss-vectors ~/src/CVEProject/cvelistV5 --cvss-version=2.0 -o unique-cvss-2-0-vectors.txt
```

To automatically split the unique CVSS vectors into separate files for each version, use the `--one-file-per-version` flag:

```sh
cvss-vectors extract-cvss-vectors ~/src/CVEProject/cvelistV5 --one-file-per-version -o .
```

### Extract unique CVSS vectors from a local copy of [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) (JSON output, one file per CVSS version)

```sh
cvss-vectors extract-cvss-vectors ~/src/CVEProject/cvelistV5 \
    --one-file-per-version -o ~/workspace/cves-to-cvss-vectors/ \
    --output-format=json
```

### Extract CVE IDs and their CVSS vectors

Text output has one CVE ID and vector per line, separated by a tab. Other formats also include the CVSS version:

```sh
cvss-vectors extract-cve-to-cvss-mappings ~/src/CVEProject/cvelistV5 -f csv -o mappings.csv
```

Use `--no-cves` to leave out the CVE IDs, which gives the same output as `extract-cvss-vectors`.

### Extract the IDs of CVEs with CVSS vectors

For example, to list CVEs with a CVSS 4.0 vector:

```sh
cvss-vectors extract-cve-ids ~/src/CVEProject/cvelistV5 -v 4.0
```

### Expand a CVSS vector from the command line (JSON output, camelCase)

> This matches the original JSON format provided by RedHatProductSecurity/cvss, except that CVSS 4.0 vectors have a version of `4.0` and an uppercase severity

```sh
cvss-vectors expand 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' \
    --key-format=camelcase \
    --no-lowercase-metric-values
```

```json
{
    "version": "3.1",
    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "attackVector": "NETWORK",
    "attackComplexity": "LOW",
    "privilegesRequired": "NONE",
    "userInteraction": "NONE",
    "scope": "UNCHANGED",
    "confidentialityImpact": "HIGH",
    "integrityImpact": "HIGH",
    "availabilityImpact": "HIGH",
    "baseScore": 9.8,
    "baseSeverity": "CRITICAL",
    "exploitCodeMaturity": "NOT_DEFINED",
    "remediationLevel": "NOT_DEFINED",
    "reportConfidence": "NOT_DEFINED",
    "temporalScore": 9.8,
    "temporalSeverity": "CRITICAL",
    "confidentialityRequirement": "NOT_DEFINED",
    "integrityRequirement": "NOT_DEFINED",
    "availabilityRequirement": "NOT_DEFINED",
    "modifiedAttackVector": "NETWORK",
    "modifiedAttackComplexity": "LOW",
    "modifiedPrivilegesRequired": "NONE",
    "modifiedUserInteraction": "NONE",
    "modifiedScope": "UNCHANGED",
    "modifiedConfidentialityImpact": "HIGH",
    "modifiedIntegrityImpact": "HIGH",
    "modifiedAvailabilityImpact": "HIGH",
    "environmentalScore": 9.8,
    "environmentalSeverity": "CRITICAL"
}
```

### Expand a CVSS vector from the command line (JSON output, snake_case, hyphenated metric values, drop undefined values)

```sh
cvss-vectors expand 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' \
    --key-format=snake_case \
    --hyphenate-metric-values \
    --drop-not-defined
```

```json
{
    "version": "3.1",
    "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "attack_vector": "network",
    "attack_complexity": "low",
    "privileges_required": "none",
    "user_interaction": "none",
    "scope": "unchanged",
    "confidentiality_impact": "high",
    "integrity_impact": "high",
    "availability_impact": "high",
    "base_score": 9.8,
    "base_severity": "critical",
    "temporal_score": 9.8,
    "temporal_severity": "critical",
    "modified_attack_vector": "network",
    "modified_attack_complexity": "low",
    "modified_privileges_required": "none",
    "modified_user_interaction": "none",
    "modified_scope": "unchanged",
    "modified_confidentiality_impact": "high",
    "modified_integrity_impact": "high",
    "modified_availability_impact": "high",
    "environmental_score": 9.8,
    "environmental_severity": "critical"
}
```

### Expand a CVSS vector from the command line (JSON output, snake_case, only scores)

```sh
cvss-vectors expand 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' \
    --key-format=snake_case \
    --output-format=json \
    --only-scores
 ```

```json
{
    "version": "3.1",
    "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "base_score": 9.8,
    "temporal_score": 9.8,
    "environmental_score": 9.8
}
```


### Expand a CVSS vector from the command line (YAML output, snake_case, only scores)

```sh
cvss-vectors expand 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' \
    --key-format=snake_case \
    --output-format=yaml \
    --only-scores
```

```yaml
version: '3.1'
vector_string: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
base_score: 9.8
temporal_score: 9.8
environmental_score: 9.8
```

### Expand a CVSS vector from the command line (Markdown table output, no header, rotate 90°, hyphenated metric values, drop undefined values, only scores)

```sh
cvss-vectors expand 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' \
    --output-format=markdown \
    --no-header \
    --rotate \
    --hyphenate-metric-values \
    --drop-not-defined \
    --only-scores
```

|     |       |
| --- | --- |
| version | 3.1 |
| vector_string | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| base_score | 9.8 |
| temporal_score | 9.8 |
| environmental_score | 9.8 |

## Usage (Python)

### Expand a CVSS vector from Python (JSON output, snake_case)

> `snake_case` is True by default

```python
from cvss_vectors import expand_cvss_vector

import json

vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'

v = expand_cvss_vector(vector, snake_case=True)
print(json.dumps(v, indent=4))
```

```json
{
    "version": "3.1",
    "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "attack_vector": "network",
    "attack_complexity": "low",
    "privileges_required": "none",
    "user_interaction": "none",
    "scope": "unchanged",
    "confidentiality_impact": "high",
    "integrity_impact": "high",
    "availability_impact": "high",
    "base_score": 9.8,
    "base_severity": "critical",
    "exploit_code_maturity": "not_defined",
    "remediation_level": "not_defined",
    "report_confidence": "not_defined",
    "temporal_score": 9.8,
    "temporal_severity": "critical",
    "confidentiality_requirement": "not_defined",
    "integrity_requirement": "not_defined",
    "availability_requirement": "not_defined",
    "modified_attack_vector": "network",
    "modified_attack_complexity": "low",
    "modified_privileges_required": "none",
    "modified_user_interaction": "none",
    "modified_scope": "unchanged",
    "modified_confidentiality_impact": "high",
    "modified_integrity_impact": "high",
    "modified_availability_impact": "high",
    "environmental_score": 9.8,
    "environmental_severity": "critical"
}
```

### Expand a CVSS vector from Python (JSON output, snake_case, only scores)

```python
from cvss_vectors import expand_cvss_vector

import json

vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'

v = expand_cvss_vector(vector, snake_case=True, only_scores=True)
print(json.dumps(v, indent=4))
```

```json
{
    "version": "3.1",
    "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "base_score": 9.8,
    "temporal_score": 9.8,
    "environmental_score": 9.8
}
```

### Expand a CVSS vector from Python (JSON output file, snake_case)

```python
from cvss_vectors import expand_cvss_vector

import json

vector = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'

info = expand_cvss_vector(vector, snake_case=True)

# Generate a safe, cross platform compatible filename
# - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
# - CVSS-3.1_AV-N_AC-L_PR-N_UI-N_S-U_C-H_I-H_A-H
safe_vector = vector.replace("/", "_").replace(":", "-")

filename = f'{safe_vector}.json'
with open(filename, 'w') as fp:
    json.dump(info, fp, indent=4)
```
