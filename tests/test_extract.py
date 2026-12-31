import io
import json

import pytest

# The command line interface is an optional extra
pytest.importorskip('click')
pl = pytest.importorskip('polars')
yaml = pytest.importorskip('yaml')

from click.testing import CliRunner

from cvss_vectors.cli import main_group
from cvss_vectors.expand import expand_cvss_vector
from cvss_vectors.extractor import CveToCvssMapping, read_cve_to_cvss_mappings_from_file
from vectors import V2_0, V3_1_LOW_COMPLEXITY, V4_0

V2 = {'cvssV2_0': {'version': '2.0', 'vectorString': V2_0}}
V3 = {'cvssV3_1': {'version': '3.1', 'vectorString': V3_1_LOW_COMPLEXITY}}
V4 = {'cvssV4_0': {'version': '4.0', 'vectorString': V4_0}}


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / 'cvelistV5'

    def add(folder, cve_id, **containers):
        path = root / 'cves' / folder / f'{cve_id}.json'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({'cveMetadata': {'cveId': cve_id}, 'containers': containers}))

    add('2024/10xxx', 'CVE-2024-10000', cna={'metrics': [V4]})
    add('2024/2xxx', 'CVE-2024-2000', cna={}, adp=[{'metrics': [V3]}])
    add('2024/2xxx', 'CVE-2024-2001', cna={})
    add('2023/1xxx', 'CVE-2023-1000', cna={'metrics': [V2, V3]})
    return root


MAPPINGS = [
    {'cve_id': 'CVE-2024-10000', 'cvss_version': '4.0', 'cvss_vector': V4_0},
    {'cve_id': 'CVE-2024-2000', 'cvss_version': '3.1', 'cvss_vector': V3_1_LOW_COMPLEXITY},
    {'cve_id': 'CVE-2023-1000', 'cvss_version': '2.0', 'cvss_vector': V2_0},
    {'cve_id': 'CVE-2023-1000', 'cvss_version': '3.1', 'cvss_vector': V3_1_LOW_COMPLEXITY},
]


def expand_mappings(mappings, **options):
    rows = []
    for m in mappings:
        expanded = expand_cvss_vector(m['cvss_vector'], **options)
        del expanded['version'], expanded['vector_string']
        rows.append(m | expanded)
    return rows


def run(*args, command='extract-cvss-vectors'):
    return CliRunner().invoke(main_group, [command, '--max-processes', '1', *map(str, args)])


def run_mappings(*args):
    return run(*args, command='extract-cve-to-cvss-mappings')


@pytest.mark.parametrize('args, expected', [
    ([], [V4_0, V3_1_LOW_COMPLEXITY, V2_0]),
    (['-f', 'text'], [V4_0, V3_1_LOW_COMPLEXITY, V2_0]),
    (['-v', '3.1'], [V3_1_LOW_COMPLEXITY]),
    (['--cvss-version', '3.1'], [V3_1_LOW_COMPLEXITY]),
    (['-v', '2.0', '-v', '4.0'], [V4_0, V2_0]),
    (['--max-cves', 1], [V4_0]),
    (['--max-cves', 2], [V4_0, V3_1_LOW_COMPLEXITY]),
    # CVEs without matching vectors don't count towards the limit
    (['--max-cves', 1, '-v', '2.0'], [V2_0]),
    (['--max-cvss-vectors', 1], [V4_0]),
    (['--max-cvss-vectors', 2], [V4_0, V3_1_LOW_COMPLEXITY]),
    (['--max-cvss-vectors', 10], [V4_0, V3_1_LOW_COMPLEXITY, V2_0]),
    (['--max-cvss-vectors', 1, '-v', '2.0'], [V2_0]),
    # Whichever limit is reached first applies
    (['--max-cvss-vectors', 2, '--max-cves', 1], [V4_0]),
    (['--max-cvss-vectors', 1, '--max-cves', 2], [V4_0]),
])
def test_writes_unique_vectors_latest_first(repo, args, expected):
    result = run(repo, *args)

    assert result.exit_code == 0
    assert result.output.splitlines() == expected


def test_output_file(repo, tmp_path):
    path = tmp_path / 'vectors.txt'

    assert run(repo, '-o', path).exit_code == 0
    assert path.read_text().splitlines() == [V4_0, V3_1_LOW_COMPLEXITY, V2_0]


def test_one_file_per_version(repo, tmp_path):
    path = tmp_path / 'vectors'

    assert run(repo, '--one-file-per-version', '-o', path).exit_code == 0
    assert {p.name: p.read_text() for p in path.iterdir()} == {
        'cvss-2.0-vectors.txt': f'{V2_0}\n',
        'cvss-3.1-vectors.txt': f'{V3_1_LOW_COMPLEXITY}\n',
        'cvss-4.0-vectors.txt': f'{V4_0}\n',
    }


def test_rejects_invalid_paths(repo, tmp_path):
    file = tmp_path / 'file.txt'
    file.touch()

    for args in (
        [repo, '--one-file-per-version'],
        [repo, '--one-file-per-version', '-o', file],
        [repo, '-o', tmp_path],
        [repo, '-f', 'parquet'],
        [tmp_path],
    ):
        result = run(*args)
        assert result.exit_code == 2, result.output
        assert 'Error' in result.output


def test_mappings_as_text(repo):
    result = run_mappings(repo)

    assert result.exit_code == 0
    assert result.output.splitlines() == [f"{m['cve_id']}\t{m['cvss_vector']}" for m in MAPPINGS]


def test_max_cvss_vectors_stops_at_the_last_new_vector(repo):
    result = run_mappings(repo, '--max-cvss-vectors', 3, '-f', 'json')

    assert json.loads(result.output) == MAPPINGS[:3]


def test_mappings_in_other_formats(repo, tmp_path):
    assert json.loads(run_mappings(repo, '-f', 'json').output) == MAPPINGS
    assert [json.loads(line) for line in run_mappings(repo, '-f', 'jsonl').output.splitlines()] == MAPPINGS
    assert yaml.safe_load(run_mappings(repo, '-f', 'yaml').output) == MAPPINGS

    csv = run_mappings(repo, '-f', 'csv').output
    assert pl.read_csv(io.StringIO(csv), infer_schema=False).to_dicts() == MAPPINGS

    markdown = run_mappings(repo, '-f', 'markdown').output.splitlines()
    assert markdown[0] == '| cve_id | cvss_version | cvss_vector |'
    assert len(markdown) == len(MAPPINGS) + 2

    path = tmp_path / 'mappings.parquet'
    assert run_mappings(repo, '-f', 'parquet', '-o', path).exit_code == 0
    assert pl.read_parquet(path).to_dicts() == MAPPINGS


def test_expanded_mappings(repo, tmp_path):
    expected = expand_mappings(MAPPINGS)
    assert json.loads(run_mappings(repo, '--expand', '-f', 'json').output) == expected
    assert list(expected[0])[:4] == ['cve_id', 'cvss_version', 'cvss_vector', 'attack_vector']
    assert not any(isinstance(v, (dict, list)) for row in expected for v in row.values())

    # Versions have different metrics, so tables have a column for each one
    columns = list(dict.fromkeys(k for row in expected for k in row))
    csv = run_mappings(repo, '--expand', '-f', 'csv').output
    assert pl.read_csv(io.StringIO(csv), infer_schema=False).to_dicts() == [
        {c: str(row[c]) if c in row else None for c in columns} for row in expected
    ]

    path = tmp_path / 'mappings'
    assert run_mappings(repo, '--expand', '--one-file-per-version', '-f', 'json', '-o', path).exit_code == 0
    assert json.loads((path / 'expanded-cvss-4.0-vectors.json').read_text()) == expected[:1]


def test_expand_options(repo):
    args = ['--drop-not-defined', '--hyphenate-metric-values', '--no-lowercase-metric-values']
    options = {'include_not_defined': False, 'hyphenate_metric_values': True, 'lowercase_metric_values': False}

    assert json.loads(run_mappings(repo, '--expand', '-f', 'json', *args).output) == expand_mappings(MAPPINGS, **options)


def test_invalid_vectors_include_the_cve_id(repo):
    path = repo / 'cves' / '2024/2xxx' / 'CVE-2024-2002.json'
    metric = {'cvssV3_1': {'version': '3.1', 'vectorString': 'CVSS:3.1/AV:N'}}
    path.write_text(json.dumps({'cveMetadata': {'cveId': 'CVE-2024-2002'}, 'containers': {'cna': {'metrics': [metric]}}}))

    result = run_mappings(repo, '--expand', '-f', 'json')
    assert result.exit_code == 1
    assert 'CVE-2024-2002' in result.output
    assert run_mappings(repo, '-f', 'json').exit_code == 0


@pytest.mark.parametrize('output_format', ['text', 'csv', 'json'])
def test_no_cves_matches_extract_cvss_vectors(repo, output_format):
    result = run_mappings(repo, '--no-cves', '-f', output_format)

    assert result.exit_code == 0
    assert result.output == run(repo, '-f', output_format).output
    assert 'CVE-' not in result.output


def test_one_file_per_version_uses_the_format_extension(repo, tmp_path):
    path = tmp_path / 'mappings'

    assert run_mappings(repo, '--one-file-per-version', '-f', 'markdown', '-o', path).exit_code == 0
    assert sorted(p.name for p in path.iterdir()) == ['cvss-2.0-vectors.md', 'cvss-3.1-vectors.md', 'cvss-4.0-vectors.md']


@pytest.mark.parametrize('args, expected', [
    ([], ['CVE-2024-10000', 'CVE-2024-2000', 'CVE-2023-1000']),
    (['-v', '3.1'], ['CVE-2024-2000', 'CVE-2023-1000']),
])
def test_cve_ids(repo, args, expected):
    result = run(repo, *args, command='extract-cve-ids')

    assert result.exit_code == 0
    assert result.output.splitlines() == expected


@pytest.mark.parametrize('output_format', ['text', 'csv', 'markdown', 'jsonl'])
def test_no_matches(repo, output_format):
    result = run(repo, '-v', '3.0', '-f', output_format)

    assert result.exit_code == 0
    assert result.output == ''


def test_mappings_include_the_organization(tmp_path):
    path = tmp_path / 'CVE-2024-3000.json'
    path.write_text(json.dumps({
        'cveMetadata': {'cveId': 'CVE-2024-3000'},
        'containers': {
            'cna': {'providerMetadata': {'orgId': 'cna-id', 'shortName': 'cna-name'}, 'metrics': [V4]},
            'adp': [
                {'providerMetadata': {'orgId': 'adp-id', 'shortName': 'adp-name'}, 'metrics': [V3]},
                # The short name is optional
                {'providerMetadata': {'orgId': 'other-id'}, 'metrics': [V2]},
            ],
        },
    }))

    assert read_cve_to_cvss_mappings_from_file(path) == [
        CveToCvssMapping('CVE-2024-3000', '4.0', V4_0, 'cna-id', 'cna-name', 'cna'),
        CveToCvssMapping('CVE-2024-3000', '3.1', V3_1_LOW_COMPLEXITY, 'adp-id', 'adp-name', 'adp'),
        CveToCvssMapping('CVE-2024-3000', '2.0', V2_0, 'other-id', None, 'adp'),
    ]


@pytest.mark.parametrize('name, output_format', [
    ('mappings.csv', 'csv'),
    ('mappings.json', 'json'),
    ('mappings.md', 'markdown'),
    ('mappings.txt', 'text'),
    ('mappings', 'text'),
    ('mappings.unknown', 'text'),
])
def test_output_format_is_inferred_from_the_file_extension(repo, tmp_path, name, output_format):
    path = tmp_path / name

    assert run_mappings(repo, '-o', path).exit_code == 0
    assert path.read_text() == run_mappings(repo, '-f', output_format).output


def test_output_format_is_not_inferred_from_directories(repo, tmp_path):
    path = tmp_path / 'vectors.json'

    assert run(repo, '--one-file-per-version', '-o', path).exit_code == 0
    assert {p.suffix for p in path.iterdir()} == {'.txt'}
