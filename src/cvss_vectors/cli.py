import json
import os
import re
from typing import TextIO

import click
import polars as pl
import yaml
from cvss_vectors import extractor
from cvss.exceptions import CVSSError

from cvss_vectors.expand import (
    DEFAULT_HYPHENATE_METRIC_VALUES,
    DEFAULT_INCLUDE_NOT_DEFINED,
    DEFAULT_LOWERCASE_METRIC_VALUES,
    DEFAULT_ONLY_SCORES,
    DEFAULT_SNAKECASE,
    expand_cvss_vector,
)

OUTPUT_FORMATS = [
    'csv',
    'yaml',
    'json',
    'jsonl',
    'markdown',
    'parquet',
]

# Output formats for the extract commands, and their file extensions
EXTRACT_OUTPUT_FORMATS = {
    'text': 'txt',
    'csv': 'csv',
    'yaml': 'yaml',
    'json': 'json',
    'jsonl': 'jsonl',
    'markdown': 'md',
    'parquet': 'parquet',
}

# Other file extensions that output formats can be inferred from
EXTENSION_ALIASES = {
    'yml': 'yaml',
    'markdown': 'markdown',
}

# Formats with a header row that can be hidden
HEADER_FORMATS = ['csv', 'markdown']

DEFAULT_JSON_INDENT = 4

SNAKE_CASE = 'snake_case'
CAMELCASE = 'camelcase'
TITLECASE = 'titlecase'

KEY_FORMATS = [SNAKE_CASE, CAMELCASE, TITLECASE]


class KeyFormat(click.ParamType):
    """
    A key format, ignoring case, hyphens, and underscores (e.g. titlecase, title-case, or title_case)
    """
    name = 'key_format'

    def get_metavar(self, *args, **kwargs):
        return f"[{'|'.join(KEY_FORMATS)}]"

    def convert(self, value, param, ctx):
        for key_format in KEY_FORMATS:
            if self.normalize(value) == self.normalize(key_format):
                return key_format
        self.fail(f"{value!r} is not one of {', '.join(KEY_FORMATS)}", param, ctx)

    @staticmethod
    def normalize(value: str) -> str:
        return re.sub('[-_]', '', value.lower())


@click.group()
def main_group():
    """
    CVSS vectors
    """


def extract_options(f):
    """
    Options shared by the extract commands
    """
    options = [
        click.argument('repo_path', type=click.Path(exists=True, file_okay=False)),
        click.option('-o', '--output-path', help='Output file, or directory if using --one-file-per-version'),
        click.option('-f', '--output-format', type=click.Choice(list(EXTRACT_OUTPUT_FORMATS)), help='Default: inferred from the output file extension, or text'),
        click.option('-v', '--cvss-version', 'cvss_versions', type=click.Choice(list(extractor.CVSS_VERSION_KEYS)), multiple=True, help='CVSS version to include (repeatable, default: all)'),
        click.option('--one-file-per-version', is_flag=True, help='Create one output file per version (e.g. cvss-4.0-vectors.txt)'),
        click.option('--max-cves', type=click.IntRange(min=1), help='Max CVEs to read vectors from, latest first (CVEs without matching vectors are skipped)'),
        click.option('--max-cvss-vectors', type=click.IntRange(min=1), help='Max unique CVSS vectors to read, latest first'),
        click.option('--max-processes', type=click.IntRange(min=1), help='Max size of process pool'),
    ]
    for option in reversed(options):
        f = option(f)
    return f


def metric_value_options(f):
    """
    Options for metric values, shared by the commands that expand vectors
    """
    options = [
        click.option('--include-not-defined/--drop-not-defined', default=DEFAULT_INCLUDE_NOT_DEFINED),
        click.option('--lowercase-metric-values/--no-lowercase-metric-values', type=bool, default=DEFAULT_LOWERCASE_METRIC_VALUES),
        click.option('--hyphenate-metric-values/--no-hyphenate-metric-values', type=bool, default=DEFAULT_HYPHENATE_METRIC_VALUES),
    ]
    for option in reversed(options):
        f = option(f)
    return f


@main_group.command('extract-cve-to-cvss-mappings')
@extract_options
@click.option('--include-cves/--no-cves', default=True, show_default=True, help='Include CVE IDs. Without them, only unique vectors are output, like extract-cvss-vectors')
@click.option('--expand/--no-expand', default=False, show_default=True, help='Include the metrics, scores, and severities of each vector as columns (except in text output)')
@metric_value_options
def extract_cve_to_cvss_mappings(
        include_cves: bool,
        expand: bool,
        include_not_defined: bool,
        lowercase_metric_values: bool,
        hyphenate_metric_values: bool,
        **options):
    """
    Extract CVE IDs and their CVSS vectors from CVEProject/cvelistV5
    """
    columns = ['cvss_version', 'cvss_vector']
    expand_options = {
        'include_not_defined': include_not_defined,
        'lowercase_metric_values': lowercase_metric_values,
        'hyphenate_metric_values': hyphenate_metric_values,
    }
    extract(['cve_id', *columns] if include_cves else columns, expand_options=expand_options if expand else None, **options)


@main_group.command('extract-cve-ids')
@extract_options
def extract_cve_ids(**options):
    """
    Extract the IDs of CVEs with CVSS vectors from CVEProject/cvelistV5
    """
    extract(['cve_id'], **options)


@main_group.command('extract-cvss-vectors')
@extract_options
def extract_cvss_vectors(**options):
    """
    Extract unique CVSS vectors from CVEProject/cvelistV5
    """
    extract(['cvss_version', 'cvss_vector'], **options)


def extract(
        columns: list[str],
        repo_path: str,
        output_path: str | None,
        output_format: str | None,
        cvss_versions: tuple[str, ...],
        one_file_per_version: bool,
        max_cves: int | None,
        max_cvss_vectors: int | None,
        max_processes: int | None,
        expand_options: dict | None = None):
    """
    Write the given columns of each mapping, without duplicate rows

    If expand_options is provided, the vector in each row is also expanded into columns, except in text output.
    """
    if output_format is None:
        # The output path is a directory when creating one file per version, so it has no file extension
        output_file = None if one_file_per_version else output_path
        output_format = infer_output_format(output_file, list(EXTRACT_OUTPUT_FORMATS), default='text')

    # Check the options first, since reading every CVE can take a while
    if not os.path.isdir(os.path.join(repo_path, 'cves')):
        raise click.BadParameter(f'{repo_path!r} has no cves directory', param_hint='REPO_PATH')

    if one_file_per_version:
        if output_path is None:
            raise click.UsageError('--one-file-per-version requires -o/--output-path')
        if os.path.exists(output_path) and not os.path.isdir(output_path):
            raise click.UsageError('Output path must be a directory when using --one-file-per-version')
    elif output_path is not None and os.path.isdir(output_path):
        raise click.UsageError('Output path must be a file unless using --one-file-per-version')
    elif output_path is None and output_format == 'parquet':
        raise click.UsageError('Parquet is a binary format: use -o/--output-path')

    # Text output has no header, and the version can already be told from the vector
    if output_format == 'text':
        columns = [c for c in columns if c != 'cvss_version']
        expand_options = None

    mappings = extractor.read_cve_to_cvss_mappings_from_cvelistv5(
        repo_path,
        cvss_versions=cvss_versions,
        max_cves=max_cves,
        max_cvss_vectors=max_cvss_vectors,
        max_workers=max_processes,
    )

    def get_rows(mappings: list[extractor.CveToCvssMapping]) -> list[dict]:
        rows = get_unique_rows(mappings, columns)
        return rows if expand_options is None else expand_rows(rows, **expand_options)

    try:
        if one_file_per_version:
            os.makedirs(output_path, exist_ok=True)
            extension = EXTRACT_OUTPUT_FORMATS[output_format]
            prefix = 'cvss' if expand_options is None else 'expanded-cvss'
            for version in extractor.CVSS_VERSION_KEYS:
                rows = get_rows([m for m in mappings if m.cvss_version == version])
                if rows:
                    write_output(rows, os.path.join(output_path, f'{prefix}-{version}-vectors.{extension}'), output_format)
        else:
            write_output(get_rows(mappings), output_path, output_format)
    except OSError as e:
        if output_path is None:
            raise
        raise click.FileError(e.filename or output_path, hint=e.strerror or str(e))


def get_unique_rows(mappings: list[extractor.CveToCvssMapping], columns: list[str]) -> list[dict]:
    """
    Get the given columns of each mapping, dropping duplicates but otherwise keeping the order
    """
    rows = dict.fromkeys(tuple(getattr(m, c) for c in columns) for m in mappings)
    return [dict(zip(columns, row)) for row in rows]


def expand_rows(rows: list[dict], **options) -> list[dict]:
    """
    Add the metrics, scores, and severities of the vector in each row as extra keys
    """
    # Many CVEs share the same vector, so only expand each one once
    expanded = {}
    for row in rows:
        vector = row['cvss_vector']
        if vector not in expanded:
            try:
                o = expand_cvss_vector(vector, **options)
            except CVSSError as e:
                raise click.ClickException(f"{row.get('cve_id', 'Invalid vector')}: {e}")
            # Rows already have the version and vector
            expanded[vector] = {k: v for k, v in o.items() if k not in ('version', 'vector_string')}
    return [row | expanded[row['cvss_vector']] for row in rows]


@main_group.command('expand')
@click.argument('vector', required=False)
@click.option('-i', '--input-file', type=click.File(encoding='utf-8'), help='Expand a file of vectors into a list, with one vector per line (- for stdin)')
@click.option('--key-format', type=KeyFormat(), default=SNAKE_CASE if DEFAULT_SNAKECASE else CAMELCASE, help='Format keys like attack_vector (default), attackVector, or "Attack Vector"')
@click.option('--only-scores', is_flag=True, default=DEFAULT_ONLY_SCORES, help='Only include the version, vector string, and scores')
@metric_value_options
@click.option('--rotate', is_flag=True, help='Output one row per entry, with the columns key and value')
@click.option('--no-header', is_flag=True, help='Omit the header from CSV output, or blank it in Markdown output')
@click.option('-o', '--output-file')
@click.option('-f', '--output-format', type=click.Choice(OUTPUT_FORMATS), help='Default: inferred from the output file extension, or json')
def expand_vector(
        vector: str | None,
        input_file: TextIO | None,
        key_format: str,
        only_scores: bool,
        include_not_defined: bool,
        lowercase_metric_values: bool,
        hyphenate_metric_values: bool,
        rotate: bool,
        no_header: bool,
        output_file: str | None,
        output_format: str | None):
    """
    Expand a CVSS vector, or a file of CVSS vectors
    """
    if (vector is None) == (input_file is None):
        raise click.UsageError('Provide either VECTOR or -i/--input-file')
    if rotate and input_file:
        raise click.UsageError('--rotate cannot be used with -i/--input-file')

    if output_format is None:
        output_format = infer_output_format(output_file, OUTPUT_FORMATS, default='json')

    if no_header and output_format not in HEADER_FORMATS:
        raise click.UsageError(f"--no-header can only be used with: {', '.join(HEADER_FORMATS)}")

    options = {
        'snake_case': key_format == SNAKE_CASE,
        'title_case': key_format == TITLECASE,
        'only_scores': only_scores,
        'include_not_defined': include_not_defined,
        'lowercase_metric_values': lowercase_metric_values,
        'hyphenate_metric_values': hyphenate_metric_values,
    }
    if input_file:
        expanded = expand_file(input_file, **options)
    else:
        try:
            expanded = expand_cvss_vector(vector, **options)
        except CVSSError as e:
            raise click.BadParameter(str(e), param_hint='VECTOR')

    try:
        write_output(rotate_dict(expanded) if rotate else expanded, output_file, output_format, header=not no_header)
    except OSError as e:
        if output_file is None:
            raise
        raise click.FileError(output_file, hint=e.strerror or str(e))


def expand_file(input_file: TextIO, **options) -> list[dict]:
    """
    Expand a file with one vector per line, ignoring blank lines
    """
    expanded = []
    for line_number, line in enumerate(input_file, start=1):
        vector = line.strip()
        if vector:
            try:
                expanded.append(expand_cvss_vector(vector, **options))
            except CVSSError as e:
                raise click.BadParameter(f'line {line_number}: {e}', param_hint='--input-file')
    return expanded


def infer_output_format(output_file: str | None, output_formats: list[str], default: str) -> str:
    """
    Infer the output format from a file extension, ignoring case, or use the default if it isn't recognized
    """
    if output_file is None:
        return default
    extensions = {extension: name for name, extension in EXTRACT_OUTPUT_FORMATS.items()} | EXTENSION_ALIASES
    output_format = extensions.get(os.path.splitext(output_file)[1].lstrip('.').lower())
    return output_format if output_format in output_formats else default


def rotate_dict(o: dict) -> list[dict]:
    """
    Rotate a dictionary into a list of rows, each with a key and a value
    """
    return [{'key': k, 'value': v} for k, v in o.items()]


def write_output(data: dict | list[dict], output_file: str | None, output_format: str, header: bool = True):
    """
    Write to the given file, or to stdout if no file is given
    """
    if output_format == 'parquet':
        if output_file is None:
            raise click.UsageError('Parquet is a binary format: use -o/--output-file')
        to_dataframe(data).write_parquet(output_file)
        return

    text = format_output(data, output_format, header=header).rstrip('\n')
    if text:
        text += '\n'
    if output_file is None:
        click.echo(text, nl=False)
    else:
        with open(output_file, 'w', encoding='utf-8', newline='') as f:
            f.write(text)


def format_output(data: dict | list[dict], output_format: str, header: bool = True) -> str:
    # There are no columns to write if there are no rows
    if data == [] and output_format in ('csv', 'markdown'):
        return ''

    if output_format == 'text':
        rows = data if isinstance(data, list) else [data]
        return '\n'.join('\t'.join(map(str, row.values())) for row in rows)
    elif output_format == 'csv':
        return to_dataframe(data).write_csv(include_header=header)
    elif output_format == 'jsonl':
        rows = data if isinstance(data, list) else [data]
        return '\n'.join(json.dumps(row) for row in rows)
    elif output_format == 'json':
        return json.dumps(data, indent=DEFAULT_JSON_INDENT)
    elif output_format == 'yaml':
        return yaml.safe_dump(data, sort_keys=False)
    elif output_format == 'markdown':
        df = to_dataframe(data)
        # Markdown tables require a header row, so it can be blanked, but not omitted
        columns = df.columns if header else [' ' * len(c) for c in df.columns]
        rows = [columns, ['---'] * df.width, *df.fill_null('').iter_rows()]
        return '\n'.join(f"| {' | '.join(map(str, row))} |" for row in rows)
    raise ValueError(f'Unsupported output format: {output_format}')


def to_dataframe(data: dict | list[dict]) -> pl.DataFrame:
    if isinstance(data, list):
        # A column can only have one type, so values are converted to strings
        # Rows can have different keys (e.g. for different CVSS versions), so include every key as a column
        columns = dict.fromkeys(k for row in data for k in row)
        return pl.DataFrame({c: [str(row[c]) if c in row else None for row in data] for c in columns})
    return pl.DataFrame([data])


if __name__ == "__main__":
    main_group()
