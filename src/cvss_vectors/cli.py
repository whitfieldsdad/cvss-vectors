import json
import re

import click
import polars as pl
import yaml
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


@main_group.command('expand')
@click.argument('vector')
@click.option('--key-format', type=KeyFormat(), default=SNAKE_CASE if DEFAULT_SNAKECASE else CAMELCASE, help='Format keys like attack_vector (default), attackVector, or "Attack Vector"')
@click.option('--only-scores', is_flag=True, default=DEFAULT_ONLY_SCORES, help='Only include the version, vector string, and scores')
@click.option('--include-not-defined/--drop-not-defined', default=DEFAULT_INCLUDE_NOT_DEFINED)
@click.option('--lowercase-metric-values/--no-lowercase-metric-values', type=bool, default=DEFAULT_LOWERCASE_METRIC_VALUES)
@click.option('--hyphenate-metric-values/--no-hyphenate-metric-values', type=bool, default=DEFAULT_HYPHENATE_METRIC_VALUES)
@click.option('--rotate', is_flag=True, help='Output one row per entry, with the columns key and value')
@click.option('--no-header', is_flag=True, help='Omit the header from CSV output, or blank it in Markdown output')
@click.option('-o', '--output-file')
@click.option('-f', '--output-format', type=click.Choice(OUTPUT_FORMATS), default='json')
def expand_vector(
        vector: str,
        key_format: str,
        only_scores: bool,
        include_not_defined: bool,
        lowercase_metric_values: bool,
        hyphenate_metric_values: bool,
        rotate: bool,
        no_header: bool,
        output_file: str | None,
        output_format: str):
    """
    Expand a CVSS vector
    """
    if no_header and output_format not in HEADER_FORMATS:
        raise click.UsageError(f"--no-header can only be used with: {', '.join(HEADER_FORMATS)}")

    try:
        expanded = expand_cvss_vector(
            vector,
            snake_case=key_format == SNAKE_CASE,
            title_case=key_format == TITLECASE,
            only_scores=only_scores,
            include_not_defined=include_not_defined,
            lowercase_metric_values=lowercase_metric_values,
            hyphenate_metric_values=hyphenate_metric_values,
        )
    except CVSSError as e:
        raise click.BadParameter(str(e), param_hint='VECTOR')

    try:
        write_output(rotate_dict(expanded) if rotate else expanded, output_file, output_format, header=not no_header)
    except OSError as e:
        if output_file is None:
            raise
        raise click.FileError(output_file, hint=e.strerror or str(e))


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
        rows = [columns, ['---'] * df.width, *df.iter_rows()]
        return '\n'.join(f"| {' | '.join(map(str, row))} |" for row in rows)
    raise ValueError(f'Unsupported output format: {output_format}')


def to_dataframe(data: dict | list[dict]) -> pl.DataFrame:
    if isinstance(data, list):
        # A column can only have one type, so values are converted to strings
        return pl.DataFrame([{k: str(v) for k, v in row.items()} for row in data])
    return pl.DataFrame([data])


if __name__ == "__main__":
    main_group()
