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
