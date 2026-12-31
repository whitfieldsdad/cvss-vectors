"""
Helpers for generating docs from a local clone of CVEProject/cvelistV5
"""
from collections import defaultdict
import datetime
import json
import os
import subprocess
import sys

from cvss_vectors.extractor import CVSS_VERSION_KEYS, read_cve_to_cvss_mappings_from_cvelistv5

INDENT = ' ' * 4

RECORD_KEYS = ['dataType', 'dataVersion', 'cveMetadata', 'containers']
METADATA_KEYS = ['cveId', 'assignerOrgId', 'assignerShortName']
CONTAINER_KEYS = ['title', 'providerMetadata']


class Omitted:
    """
    Stands in for one or more omitted keys or items, and is displayed as ...
    """


def print_table(root: str, examples: dict[tuple[str, str], str]):
    """
    Print the number of unique CVEs with each type of vector, by container and CVSS version
    """
    # Quarto's Jupyter kernel deletes this attribute, but multiprocessing needs it to start the process pool
    main = sys.modules['__main__']
    if not hasattr(main, '__spec__'):
        main.__spec__ = None

    cve_ids = defaultdict(set)
    for m in read_cve_to_cvss_mappings_from_cvelistv5(root):
        cve_ids[m.organization_type, m.cvss_version].add(m.cve_id)

    print('| Container | CVSS version | Example | CVEs with this vector type |')
    print('|---|---|---|---|')
    for container in ['cna', 'adp']:
        for version in sorted(CVSS_VERSION_KEYS, reverse=True):
            key = container, version
            count = len(cve_ids[key])
            if count and key not in examples:
                raise ValueError(f'CVEs were found, but there is no example for: {key}')
            example = examples[key] if count else 'None found'
            print(f'| {container.upper()} | {version} | {example} | {count:,} |')


def print_build_note(root: str):
    updated = subprocess.run(
        ['git', '-C', root, 'log', '-1', '--format=%cs'], check=True, capture_output=True, text=True,
    ).stdout.strip()
    print(
        f'> Built on {datetime.date.today()} from a copy of '
        f'[CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) last updated on {updated}.'
    )


def print_example(root: str, cve_id: str, container: str, cvss_version: str, extra_keys: list[str] | None = None):
    """
    Print a truncated CVE record with the CVSS vectors of one version from one type of container.

    The title and provider of every container are included. `extra_keys` are also included from the containers with a matching vector.
    """
    record = read_record(root, cve_id)
    metric_key = CVSS_VERSION_KEYS[cvss_version]

    def truncate_container(o: dict, name: str) -> dict:
        if name != container or not any(metric_key in m for m in o.get('metrics', [])):
            return truncate(o, CONTAINER_KEYS)
        metrics = [truncate(m, [metric_key]) if metric_key in m else Omitted() for m in o['metrics']]
        return truncate({**o, 'metrics': merge_omitted(metrics)}, [*CONTAINER_KEYS, 'metrics', *(extra_keys or [])])

    containers = record['containers']
    adps = containers.get('adp', [])
    sources = [containers['cna']] if container == 'cna' else adps
    if not any(metric_key in m for source in sources for m in source.get('metrics', [])):
        raise ValueError(f'{cve_id} has no CVSS {cvss_version} vector in its {container.upper()} container')

    truncated = {
        **{k: record[k] for k in RECORD_KEYS},
        'cveMetadata': truncate(record['cveMetadata'], METADATA_KEYS),
        'containers': {'cna': truncate_container(containers['cna'], 'cna')},
    }
    if adps:
        truncated['containers']['adp'] = [truncate_container(adp, 'adp') for adp in adps]
    print(f'```json\n{format_json(truncated)}\n```')


def read_record(root: str, cve_id: str) -> dict:
    _, year, number = cve_id.split('-')
    with open(os.path.join(root, 'cves', year, f'{number[:-3]}xxx', f'{cve_id}.json'), encoding='utf-8') as f:
        return json.load(f)


def truncate(o: dict, keys: list[str]) -> dict:
    """
    Keep the given keys in their original order, replacing each run of other keys with a placeholder
    """
    truncated = {}
    omitting = False
    for k, v in o.items():
        if k in keys:
            truncated[k] = v
        elif not omitting:
            truncated[Omitted()] = None
        omitting = k not in keys
    return truncated


def merge_omitted(items: list) -> list:
    return [
        item for i, item in enumerate(items)
        if not (i and isinstance(item, Omitted) and isinstance(items[i - 1], Omitted))
    ]


def format_json(o, indent: str = '') -> str:
    """
    Like json.dumps, but with ... in place of anything omitted
    """
    if not isinstance(o, (dict, list)) or not o:
        return json.dumps(o, ensure_ascii=False)

    inner = indent + INDENT
    if isinstance(o, dict):
        brackets = '{}'
        entries = ['...' if isinstance(k, Omitted) else f'{json.dumps(k)}: {format_json(v, inner)}' for k, v in o.items()]
    else:
        brackets = '[]'
        entries = ['...' if isinstance(v, Omitted) else format_json(v, inner) for v in o]

    lines = [
        inner + entry + (',' if entry != '...' and i < len(entries) - 1 else '')
        for i, entry in enumerate(entries)
    ]
    return '\n'.join([brackets[0], *lines, indent + brackets[1]])
