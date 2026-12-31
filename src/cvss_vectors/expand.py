import json
import re

from cvss import CVSS2, CVSS3, CVSS4


CVSS_2_0 = 'CVSS 2.0'
CVSS_3_0 = 'CVSS 3.0'
CVSS_3_1 = 'CVSS 3.1'
CVSS_4_0 = 'CVSS 4.0'

PARSERS = {
    CVSS_2_0: CVSS2,
    CVSS_3_0: CVSS3,
    CVSS_3_1: CVSS3,
    CVSS_4_0: CVSS4,
}

DEFAULT_SNAKECASE = True
DEFAULT_INCLUDE_NOT_DEFINED = True
DEFAULT_LOWERCASE_METRIC_VALUES = True
DEFAULT_HYPHENATE_METRIC_VALUES = False
DEFAULT_TITLECASE = False
DEFAULT_ONLY_SCORES = False


def expand_cvss_vector(
        vector: str,
        snake_case: bool = DEFAULT_SNAKECASE,
        lowercase_metric_values: bool = DEFAULT_LOWERCASE_METRIC_VALUES,
        include_not_defined: bool = DEFAULT_INCLUDE_NOT_DEFINED,
        hyphenate_metric_values: bool = DEFAULT_HYPHENATE_METRIC_VALUES,
        title_case: bool = DEFAULT_TITLECASE,
        only_scores: bool = DEFAULT_ONLY_SCORES) -> dict:
    """
    Expand a CVSS vector into a dictionary of its metrics, scores, and severities.

    If title_case is set, keys are formatted like "Attack Vector", and snake_case is ignored.
    If only_scores is set, only the version, vector string, and scores are included.
    """
    version = parse_cvss_version(vector)
    cls = PARSERS[version]

    # The JSON round trip converts Decimal scores to floats
    o = json.loads(json.dumps(cls(vector).as_json()))

    # For CVSS 4.0, the wrapped library returns a version of "4" and title case severities, unlike other versions
    o['version'] = version.removeprefix('CVSS ')
    if 'baseSeverity' in o:
        o['baseSeverity'] = o['baseSeverity'].upper()

    # Optionally drop everything except for the version, vector string, and scores
    if only_scores:
        o = {k: v for k, v in o.items() if k in ('version', 'vectorString') or k.endswith('Score')}

    # Optionally drop any entries with a value of "NOT_DEFINED"
    if not include_not_defined:
        o = {k: v for k, v in o.items() if v != 'NOT_DEFINED'}

    # Optionally reformat all values except for the vector itself
    for k, v in o.items():
        if k != 'vectorString' and isinstance(v, str):
            if lowercase_metric_values:
                v = v.lower()
            if hyphenate_metric_values:
                v = v.replace('_', '-')
            o[k] = v

    # Optionally convert all keys from camelCase to Title Case or snake_case
    if title_case:
        o = {_camelcase_to_title_case(k): v for k, v in o.items()}
    elif snake_case:
        o = {_camelcase_to_snake_case(k): v for k, v in o.items()}

    return o


def parse_cvss_version(vector: str) -> str:
    """
    Parse the CVSS version from the given vector string.

    CVSS 2.0 vectors have no version prefix, so anything without a known prefix is treated as CVSS 2.0.
    """
    if vector.startswith('CVSS:4.0/'):
        return CVSS_4_0
    elif vector.startswith('CVSS:3.1/'):
        return CVSS_3_1
    elif vector.startswith('CVSS:3.0/'):
        return CVSS_3_0
    else:
        return CVSS_2_0


def _camelcase_to_snake_case(text: str) -> str:
    return re.sub(r'(?<!^)(?=[A-Z])', '_', text).lower()


def _camelcase_to_title_case(text: str) -> str:
    if text == 'version':
        return 'CVSS Version'
    return _camelcase_to_snake_case(text).replace('_', ' ').title()
