import pytest
from cvss.exceptions import CVSSError

from cvss_vectors import expand_cvss_vector, parse_cvss_version
from vectors import CASES, V2_0, V3_0, V3_1_LOW_COMPLEXITY, V4_0, VECTORS


@pytest.mark.parametrize('vector, version, score, severity', CASES)
def test_version_score_and_severity(vector, version, score, severity):
    expanded = expand_cvss_vector(vector)

    assert parse_cvss_version(vector) == version
    assert expanded['vector_string'] == vector
    assert expanded['base_score'] == score
    assert expanded.get('base_severity') == severity


def test_expands_cvss_2_0_metrics():
    assert expand_cvss_vector(V2_0, include_not_defined=False) == {
        'version': '2.0',
        'vector_string': V2_0,
        'base_score': 7.6,
        'access_vector': 'network',
        'access_complexity': 'high',
        'authentication': 'none',
        'confidentiality_impact': 'complete',
        'integrity_impact': 'complete',
        'availability_impact': 'complete',
        'temporal_score': 0.0,
        'environmental_score': 0.0,
    }


def test_expands_cvss_3_1_metrics():
    expanded = expand_cvss_vector(V3_1_LOW_COMPLEXITY)

    assert expanded['attack_vector'] == 'network'
    assert expanded['attack_complexity'] == 'low'
    assert expanded['privileges_required'] == 'none'
    assert expanded['user_interaction'] == 'none'
    assert expanded['scope'] == 'unchanged'
    assert expanded['confidentiality_impact'] == 'high'
    assert expanded['integrity_impact'] == 'high'
    assert expanded['availability_impact'] == 'high'


@pytest.mark.parametrize('vector', VECTORS)
def test_not_defined_metrics_are_optional(vector):
    everything = expand_cvss_vector(vector)
    defined = expand_cvss_vector(vector, include_not_defined=False)

    assert 'not_defined' in everything.values()
    assert defined == {k: v for k, v in everything.items() if v != 'not_defined'}


def test_original_keys_and_values_can_be_kept():
    expanded = expand_cvss_vector(V3_1_LOW_COMPLEXITY, snake_case=False, lowercase_metric_values=False)

    assert expanded['attackVector'] == 'NETWORK'
    assert expanded['baseSeverity'] == 'CRITICAL'
    assert expanded['remediationLevel'] == 'NOT_DEFINED'


@pytest.mark.parametrize('vector', VECTORS)
def test_hyphenate_metric_values(vector):
    expanded = expand_cvss_vector(vector, hyphenate_metric_values=True)

    assert 'not-defined' in expanded.values()
    assert 'not_defined' not in expanded.values()
    assert expanded['vector_string'] == vector


@pytest.mark.parametrize('vector', ['', 'not a vector', 'CVSS:3.1/AV:N'])
def test_invalid_vectors_are_rejected(vector):
    with pytest.raises(CVSSError):
        expand_cvss_vector(vector)


@pytest.mark.parametrize('vector, version, score, severity', CASES)
def test_version_and_severity_are_consistent(vector, version, score, severity):
    expanded = expand_cvss_vector(vector, lowercase_metric_values=False)

    assert f"CVSS {expanded['version']}" == version
    assert expanded.get('base_severity') == (severity.upper() if severity else None)


def test_title_case():
    expanded = expand_cvss_vector(V3_1_LOW_COMPLEXITY, title_case=True)

    assert list(expanded.values()) == list(expand_cvss_vector(V3_1_LOW_COMPLEXITY).values())
    assert expanded['CVSS Version'] == '3.1'
    assert expanded['Vector String'] == V3_1_LOW_COMPLEXITY
    assert expanded['Attack Vector'] == 'network'
    assert expanded['Modified Privileges Required'] == 'none'


@pytest.mark.parametrize('vector', VECTORS)
def test_title_case_keys_are_unique(vector):
    assert len(expand_cvss_vector(vector, title_case=True)) == len(expand_cvss_vector(vector))


@pytest.mark.parametrize('vector, keys', [
    (V2_0, ['version', 'vector_string', 'base_score', 'temporal_score', 'environmental_score']),
    (V3_0, ['version', 'vector_string', 'base_score', 'temporal_score', 'environmental_score']),
    (V3_1_LOW_COMPLEXITY, ['version', 'vector_string', 'base_score', 'temporal_score', 'environmental_score']),
    (V4_0, ['version', 'vector_string', 'base_score']),
])
def test_only_scores(vector, keys):
    everything = expand_cvss_vector(vector)

    assert expand_cvss_vector(vector, only_scores=True) == {k: everything[k] for k in keys}


def test_only_scores_with_title_case():
    expanded = expand_cvss_vector(V3_1_LOW_COMPLEXITY, only_scores=True, title_case=True)

    assert list(expanded) == ['CVSS Version', 'Vector String', 'Base Score', 'Temporal Score', 'Environmental Score']
