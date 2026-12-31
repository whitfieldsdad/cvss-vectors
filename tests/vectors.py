"""
CVSS vectors associated with CVE-2024-10914 (D-Link NAS command injection)
"""
from cvss_vectors import CVSS_2_0, CVSS_3_0, CVSS_3_1, CVSS_4_0

V4_0 = 'CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'
V3_1_LOW_COMPLEXITY = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
V3_1_HIGH_COMPLEXITY = 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'
V3_0 = 'CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H'
V2_0 = 'AV:N/AC:H/Au:N/C:C/I:C/A:C'

# (vector, version, base score, severity); CVSS 2.0 output has no severity
CASES = [
    (V4_0, CVSS_4_0, 9.2, 'critical'),
    (V3_1_LOW_COMPLEXITY, CVSS_3_1, 9.8, 'critical'),
    (V3_1_HIGH_COMPLEXITY, CVSS_3_1, 8.1, 'high'),
    (V3_0, CVSS_3_0, 8.1, 'high'),
    (V2_0, CVSS_2_0, 7.6, None),
]

VECTORS = [case[0] for case in CASES]
