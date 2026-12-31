import io
import json

import pytest

# The command line interface is an optional extra
pytest.importorskip('click')
pl = pytest.importorskip('polars')
yaml = pytest.importorskip('yaml')

from click.testing import CliRunner

from cvss_vectors import expand_cvss_vector
from cvss_vectors.cli import main_group
from vectors import V3_1_LOW_COMPLEXITY, VECTORS


def run(*args):
    return CliRunner().invoke(main_group, ['expand', *map(str, args)])


@pytest.mark.parametrize('vector', VECTORS)
def test_json_is_the_default(vector):
    result = run(vector)

    assert result.exit_code == 0
    assert json.loads(result.output) == expand_cvss_vector(vector)


@pytest.mark.parametrize('vector', VECTORS)
def test_text_formats(vector):
    expected = expand_cvss_vector(vector)

    assert json.loads(run(vector, '-f', 'jsonl').output) == expected
    assert yaml.safe_load(run(vector, '-f', 'yaml').output) == expected

    csv = pl.read_csv(io.StringIO(run(vector, '-f', 'csv').output), schema_overrides={'version': pl.String})
    assert csv.row(0, named=True) == expected

    markdown = run(vector, '-f', 'markdown').output.splitlines()
    assert markdown == [
        f"| {' | '.join(expected)} |",
        f"| {' | '.join(['---'] * len(expected))} |",
        f"| {' | '.join(map(str, expected.values()))} |",
    ]


@pytest.mark.parametrize('vector', VECTORS)
def test_rotate(tmp_path, vector):
    expanded = expand_cvss_vector(vector)
    expected = [{'key': k, 'value': v} for k, v in expanded.items()]
    expected_strings = [{'key': k, 'value': str(v)} for k, v in expanded.items()]

    assert json.loads(run(vector, '--rotate').output) == expected
    assert yaml.safe_load(run(vector, '--rotate', '-f', 'yaml').output) == expected

    jsonl = run(vector, '--rotate', '-f', 'jsonl').output.splitlines()
    assert [json.loads(line) for line in jsonl] == expected

    csv = run(vector, '--rotate', '-f', 'csv').output
    assert pl.read_csv(io.StringIO(csv), infer_schema=False).to_dicts() == expected_strings

    markdown = run(vector, '--rotate', '-f', 'markdown').output.splitlines()
    assert markdown == ['| key | value |', '| --- | --- |', *(f'| {k} | {v} |' for k, v in expanded.items())]

    path = tmp_path / 'output.parquet'
    assert run(vector, '--rotate', '-f', 'parquet', '-o', path).exit_code == 0
    assert pl.read_parquet(path).to_dicts() == expected_strings


@pytest.mark.parametrize('output_format', ['csv', 'yaml', 'json', 'jsonl', 'markdown'])
def test_file_output_matches_stdout(tmp_path, output_format):
    path = tmp_path / 'output'
    result = run(V3_1_LOW_COMPLEXITY, '-f', output_format, '-o', path)

    assert result.exit_code == 0
    assert result.output == ''
    assert path.read_text() == run(V3_1_LOW_COMPLEXITY, '-f', output_format).output


@pytest.mark.parametrize('vector', VECTORS)
def test_parquet_file(tmp_path, vector):
    path = tmp_path / 'output.parquet'

    assert run(vector, '-f', 'parquet', '-o', path).exit_code == 0
    assert pl.read_parquet(path).row(0, named=True) == expand_cvss_vector(vector)


def test_parquet_is_not_written_to_stdout():
    result = run(V3_1_LOW_COMPLEXITY, '-f', 'parquet')

    assert result.exit_code == 2
    assert 'Parquet is a binary format' in result.output


def test_options_are_passed_through():
    result = run(
        V3_1_LOW_COMPLEXITY, '--key-format=camelcase', '--drop-not-defined',
        '--no-lowercase-metric-values', '--hyphenate-metric-values',
    )

    assert json.loads(result.output) == expand_cvss_vector(
        V3_1_LOW_COMPLEXITY, snake_case=False, include_not_defined=False,
        lowercase_metric_values=False, hyphenate_metric_values=True,
    )


@pytest.mark.parametrize('vector', ['', 'not a vector', 'CVSS:3.1/AV:N'])
def test_invalid_vectors_are_usage_errors(vector):
    result = run(vector)

    assert result.exit_code == 2
    assert 'Invalid value for VECTOR' in result.output


@pytest.mark.parametrize('output_format', ['json', 'parquet'])
def test_unwritable_output_file(tmp_path, output_format):
    result = run(V3_1_LOW_COMPLEXITY, '-f', output_format, '-o', tmp_path / 'missing' / 'output')

    assert result.exit_code == 1
    assert 'Could not open file' in result.output


@pytest.mark.parametrize('args', [[], ['--rotate']])
def test_no_header(args):
    csv = run(V3_1_LOW_COMPLEXITY, *args, '-f', 'csv').output.splitlines()
    assert run(V3_1_LOW_COMPLEXITY, *args, '-f', 'csv', '--no-header').output.splitlines() == csv[1:]

    markdown = run(V3_1_LOW_COMPLEXITY, *args, '-f', 'markdown').output.splitlines()
    header, *rest = run(V3_1_LOW_COMPLEXITY, *args, '-f', 'markdown', '--no-header').output.splitlines()
    assert rest == markdown[1:]
    assert set(header) == {'|', ' '}
    assert header.count('|') == markdown[0].count('|')


@pytest.mark.parametrize('output_format', ['yaml', 'json', 'jsonl', 'parquet'])
def test_no_header_is_rejected_for_formats_without_one(tmp_path, output_format):
    path = tmp_path / 'output'
    result = run(V3_1_LOW_COMPLEXITY, '--no-header', '-f', output_format, '-o', path)

    assert result.exit_code == 2
    assert '--no-header can only be used with: csv, markdown' in result.output
    assert not path.exists()


@pytest.mark.parametrize('key_format, key', [
    ('snake_case', 'attack_vector'),
    ('snake-case', 'attack_vector'),
    ('snakecase', 'attack_vector'),
    ('camelcase', 'attackVector'),
    ('camel-case', 'attackVector'),
    ('camel_case', 'attackVector'),
    ('camelCase', 'attackVector'),
    ('titlecase', 'Attack Vector'),
    ('title-case', 'Attack Vector'),
    ('title_case', 'Attack Vector'),
])
def test_key_format(key_format, key):
    result = run(V3_1_LOW_COMPLEXITY, f'--key-format={key_format}')

    assert key in json.loads(result.stdout)
    assert result.stderr == ''


def test_unknown_key_formats_are_rejected():
    result = run(V3_1_LOW_COMPLEXITY, '--key-format=kebab')

    assert result.exit_code == 2
    assert "'kebab' is not one of snake_case, camelcase, titlecase" in result.output


@pytest.mark.parametrize('switch', ['--snake-case', '--camelcase', '--titlecase'])
def test_key_switches_are_removed(switch):
    assert run(V3_1_LOW_COMPLEXITY, switch).exit_code == 2


@pytest.mark.parametrize('vector', VECTORS)
def test_only_scores(vector):
    result = run(vector, '--only-scores')

    assert result.exit_code == 0
    assert json.loads(result.output) == expand_cvss_vector(vector, only_scores=True)


def test_title_case_table():
    lines = run(V3_1_LOW_COMPLEXITY, '--key-format=titlecase', '--rotate', '-f', 'markdown').output.splitlines()

    assert lines[:3] == ['| key | value |', '| --- | --- |', '| CVSS Version | 3.1 |']
    assert '| Attack Vector | network |' in lines


@pytest.mark.parametrize('name, output_format', [
    ('output.csv', 'csv'),
    ('output.yaml', 'yaml'),
    ('output.yml', 'yaml'),
    ('output.json', 'json'),
    ('output.jsonl', 'jsonl'),
    ('output.md', 'markdown'),
    ('output.markdown', 'markdown'),
    ('output.CSV', 'csv'),
    # Anything else uses the default
    ('output', 'json'),
    ('output.txt', 'json'),
    ('output.unknown', 'json'),
])
def test_output_format_is_inferred_from_the_file_extension(tmp_path, name, output_format):
    path = tmp_path / name

    assert run(V3_1_LOW_COMPLEXITY, '-o', path).exit_code == 0
    assert path.read_text() == run(V3_1_LOW_COMPLEXITY, '-f', output_format).output


def test_parquet_is_inferred_from_the_file_extension(tmp_path):
    path = tmp_path / 'output.parquet'

    assert run(V3_1_LOW_COMPLEXITY, '-o', path).exit_code == 0
    assert pl.read_parquet(path).row(0, named=True) == expand_cvss_vector(V3_1_LOW_COMPLEXITY)


def test_output_format_overrides_the_file_extension(tmp_path):
    path = tmp_path / 'output.csv'

    assert run(V3_1_LOW_COMPLEXITY, '-f', 'yaml', '-o', path).exit_code == 0
    assert path.read_text() == run(V3_1_LOW_COMPLEXITY, '-f', 'yaml').output


def test_no_header_uses_the_inferred_format(tmp_path):
    assert run(V3_1_LOW_COMPLEXITY, '--no-header', '-o', tmp_path / 'output.csv').exit_code == 0
    assert run(V3_1_LOW_COMPLEXITY, '--no-header', '-o', tmp_path / 'output.json').exit_code == 2


@pytest.fixture
def input_file(tmp_path):
    path = tmp_path / 'vectors.txt'
    path.write_text('\n\n'.join(VECTORS) + '\n')
    return path


def test_input_file(tmp_path, input_file):
    path = tmp_path / 'output.json'

    assert run('-i', input_file, '-o', path).exit_code == 0
    assert json.loads(path.read_text()) == [expand_cvss_vector(v) for v in VECTORS]


def test_input_file_with_different_keys_per_row(input_file):
    expected = [expand_cvss_vector(v, include_not_defined=False) for v in VECTORS]
    columns = list(dict.fromkeys(k for row in expected for k in row))

    csv = run('-i', input_file, '--drop-not-defined', '-f', 'csv').output
    rows = pl.read_csv(io.StringIO(csv), infer_schema=False).to_dicts()
    assert rows == [{c: str(row[c]) if c in row else None for c in columns} for row in expected]

    markdown = run('-i', input_file, '--drop-not-defined', '-f', 'markdown').output.splitlines()
    assert markdown[2:] == [f"| {' | '.join(str(row.get(c, '')) for c in columns)} |" for row in expected]


def test_invalid_vectors_in_input_files_include_the_line_number(tmp_path):
    path = tmp_path / 'vectors.txt'
    path.write_text(f'{V3_1_LOW_COMPLEXITY}\nnot a vector\n')
    result = run('-i', path)

    assert result.exit_code == 2
    assert 'line 2' in result.output


def test_input_file_usage_errors(input_file):
    for args in ([], [V3_1_LOW_COMPLEXITY, '-i', input_file], ['-i', input_file, '--rotate']):
        assert run(*args).exit_code == 2
