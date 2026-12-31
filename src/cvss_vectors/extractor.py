from collections import deque
from concurrent.futures import Executor, ProcessPoolExecutor
from dataclasses import dataclass
import functools
import glob
import itertools
import json
import os
from typing import Callable, Iterable, Iterator, List, Optional, Tuple


CVSS_VERSION_KEYS = {
    '2.0': 'cvssV2_0',
    '3.0': 'cvssV3_0',
    '3.1': 'cvssV3_1',
    '4.0': 'cvssV4_0',
}

BATCH_SIZE = 500

@dataclass()
class CvssVector:
    vector: str
    version: str


@dataclass()
class CveToCvssMapping:
    cve_id: str
    cvss_version: str
    cvss_vector: str
    organization_id: Optional[str]
    organization_name: Optional[str]  # Short name (e.g. palo_alto)
    organization_type: str  # 'cna' or 'adp'


def read_cve_to_cvss_mappings_from_cvelistv5(
        root: str, 
        cvss_versions: Optional[Iterable[str]] = None,
        max_workers: int = None,
        max_cves: int | None = None,
        max_cvss_vectors: int | None = None) -> List[CveToCvssMapping]:

    paths = _iter_cvelistv5_paths(root)
    return read_cve_to_cvss_mappings_from_files(
        paths,
        cvss_versions=cvss_versions,
        max_workers=max_workers,
        max_cves=max_cves,
        max_cvss_vectors=max_cvss_vectors,
    )
    

def _iter_cvelistv5_paths(root: str) -> Iterator[str]:
    """
    Yield paths latest first, one folder at a time (e.g. cves/2024/10xxx), so that callers can stop early without listing every file.
    """
    years = glob.glob(os.path.join(root, 'cves/[0-9]*'))
    for year in sorted(years, key=lambda path: int(os.path.basename(path)), reverse=True):
        folders = glob.glob(os.path.join(year, '*xxx'))
        for folder in sorted(folders, key=_get_folder_sort_key, reverse=True):
            paths = glob.glob(os.path.join(folder, 'CVE-*.json'))
            yield from sorted(paths, key=_get_cve_sort_key, reverse=True)


def _get_folder_sort_key(path: str) -> int:
    """
    Sort folders by their thousands (e.g. 10xxx comes after 2xxx).
    """
    return int(os.path.basename(path).removesuffix('xxx'))


def _get_cve_sort_key(path: str) -> Tuple[int, int]:
    """
    Sort numerically by year, then by number (e.g. CVE-2024-10000 comes after CVE-2024-2000).
    """
    stem, _ = os.path.splitext(os.path.basename(path))
    _, year, number = stem.split('-')
    return int(year), int(number)


def read_cve_to_cvss_mappings_from_files(
    paths: Iterable[str],
    cvss_versions: Optional[Iterable[str]] = None,
    max_workers: Optional[int] = None,
    max_cves: Optional[int] = None,
    max_cvss_vectors: Optional[int] = None,
) -> List[CveToCvssMapping]:
    """
    Read files using a process pool, since parsing JSON is CPU-bound. Mappings are returned in the same order as the paths.

    If `max_cves` is provided, stop once mappings have been found for that many unique CVEs. CVEs without any matching mappings don't count.

    If `max_cvss_vectors` is provided, stop as soon as that many unique CVSS vectors have been found. If both limits are provided, stop at whichever is reached first.
    """
    mappings = []
    cve_ids = set()
    cvss_vectors = set()

    # Submit batches, since creating one future per file is slow with hundreds of thousands of files.
    batches = itertools.batched(paths, BATCH_SIZE)
    max_workers = max_workers or os.cpu_count() or 1
    executor = ProcessPoolExecutor(max_workers=max_workers)
    try:
        for batch in _map_lazily(executor, functools.partial(_read_batch, cvss_versions=cvss_versions), batches, max_workers * 2):
            for mapping in batch:
                if mapping.cve_id not in cve_ids:
                    if len(cve_ids) == max_cves:
                        return mappings
                    cve_ids.add(mapping.cve_id)
                if len(cvss_vectors) == max_cvss_vectors:
                    return mappings
                cvss_vectors.add(mapping.cvss_vector)
                mappings.append(mapping)

            if len(cve_ids) == max_cves or len(cvss_vectors) == max_cvss_vectors:
                break
        return mappings
    finally:
        # Drop any batches that haven't started yet
        executor.shutdown(cancel_futures=True)


def _map_lazily(executor: Executor, f: Callable, items: Iterable, max_pending: int) -> Iterator:
    """
    Like executor.map, but only submits a few items ahead, so that callers can stop early.
    """
    items = iter(items)
    pending = deque(executor.submit(f, item) for item in itertools.islice(items, max_pending))
    while pending:
        yield pending.popleft().result()
        pending.extend(executor.submit(f, item) for item in itertools.islice(items, 1))


def _read_batch(paths: Iterable[str], cvss_versions: Optional[Iterable[str]] = None) -> List[CveToCvssMapping]:
    return [m for path in paths for m in read_cve_to_cvss_mappings_from_file(path, cvss_versions=cvss_versions)]


def read_cve_to_cvss_mappings_from_file(path: str, cvss_versions: Optional[Iterable[str]] = None) -> List[CveToCvssMapping]:
    """
    If `cvss_versions` is provided (e.g. ['4.0']), only those versions are returned. Otherwise, all versions are returned.
    """
    keys = _get_cvss_version_keys(cvss_versions)

    with open(path, 'rb') as fp:
        data = fp.read()

    # Parsing JSON is the slowest step, so skip files that don't mention any of the requested versions.
    if not any(key.encode() in data for key in keys):
        return []

    record = json.loads(data)

    cve_id = record['cveMetadata']['cveId']
    containers = record.get('containers', {})

    mappings = []
    typed_containers = [('cna', containers.get('cna', {})), *(('adp', adp) for adp in containers.get('adp', []))]
    for organization_type, container in typed_containers:
        provider = container.get('providerMetadata', {})
        for metric in container.get('metrics', []):
            for key in keys:
                m = metric.get(key)
                if m:
                    mappings.append(CveToCvssMapping(
                        cve_id=cve_id,
                        cvss_version=m['version'],
                        cvss_vector=m['vectorString'],
                        organization_id=provider.get('orgId'),
                        organization_name=provider.get('shortName'),
                        organization_type=organization_type,
                    ))
    return mappings


def _get_cvss_version_keys(cvss_versions: Optional[Iterable[str]] = None) -> List[str]:
    versions = set(cvss_versions or ())
    unknown = versions - CVSS_VERSION_KEYS.keys()
    if unknown:
        raise ValueError(f'Unsupported CVSS versions: {sorted(unknown)} (expected: {list(CVSS_VERSION_KEYS)})')
    return [key for version, key in CVSS_VERSION_KEYS.items() if not versions or version in versions]
