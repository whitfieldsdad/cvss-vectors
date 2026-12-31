# Extracting mappings between CVEs and CVSS vectors

Mappings between CVEs and CVSS vectors are found in one of two locations:

- [CNA container](#cna-container): added by CNA (CVE Numbering Authority) 
- [ADP container](#adp-container): added by ADP (Automated Data Provider) (e.g. CISA ADP [Vulnrichment](https://github.com/cisagov/vulnrichment)) 

| Container | CVSS version | Example | CVEs with this vector type |
|---|---|---|---|
| CNA | 4.0 | CVE-2025-5777 (Citrix NetScaler) | 57,402 |
| CNA | 3.1 | CVE-2024-3400 (Palo Alto PAN-OS) | 173,525 |
| CNA | 3.0 | CVE-2025-9491 (Windows LNK files, from ZDI) | 34,292 |
| CNA | 2.0 | CVE-2014-0883 (IBM Power HMC) | 18,906 |
| ADP | 4.0 | CVE-2025-9491 (Windows LNK files, from CISA) | 5 |
| ADP | 3.1 | CVE-2021-44228 (Apache Log4j, from CISA) | 50,475 |
| ADP | 3.0 | None found | 0 |
| ADP | 2.0 | None found | 0 |

> Built on 2026-12-31 from a copy of [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) last updated on 2026-12-24.

## CNA container

The CNA container is added by the CNA (CVE Numbering Authority) and contains CVSS vectors provided by the CNA for the corresponding CVE.

- [CNA container - CVSS 4.0 vectors](#cna-container---cvss-4-0-vectors)
- [CNA container - CVSS 3.1 vectors](#cna-container---cvss-3-1-vectors)
- [CNA container - CVSS 3.0 vectors](#cna-container---cvss-3-0-vectors)
- [CNA container - CVSS 2.0 vectors](#cna-container---cvss-2-0-vectors)

### CNA container - CVSS 4.0 vectors

```json
{
    "dataType": "CVE_RECORD",
    "dataVersion": "5.2",
    "cveMetadata": {
        "cveId": "CVE-2025-5777",
        ...
    },
    "containers": {
        "cna": {
            ...
            "metrics": [
                {
                    "cvssV4_0": {
                        "Automatable": "NOT_DEFINED",
                        "Recovery": "NOT_DEFINED",
                        "Safety": "NOT_DEFINED",
                        "attackComplexity": "LOW",
                        "attackRequirements": "NONE",
                        "attackVector": "NETWORK",
                        "baseScore": 9.3,
                        "baseSeverity": "CRITICAL",
                        "privilegesRequired": "NONE",
                        "providerUrgency": "NOT_DEFINED",
                        "subAvailabilityImpact": "LOW",
                        "subConfidentialityImpact": "LOW",
                        "subIntegrityImpact": "LOW",
                        "userInteraction": "NONE",
                        "valueDensity": "NOT_DEFINED",
                        "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:L/SA:L",
                        "version": "4.0",
                        "vulnAvailabilityImpact": "HIGH",
                        "vulnConfidentialityImpact": "HIGH",
                        "vulnIntegrityImpact": "HIGH",
                        "vulnerabilityResponseEffort": "NOT_DEFINED"
                    },
                    ...
                }
            ],
            ...
            "providerMetadata": {
                "orgId": "e437aed5-38e0-4fa3-a98b-cb73e7acaec6",
                "shortName": "Citrix",
                "dateUpdated": "2025-06-24T00:57:12.458Z"
            },
            ...
            "title": "NetScaler ADC and NetScaler Gateway - Insufficient input validation leading to memory overread",
            ...
        }
    }
}
```

### CNA container - CVSS 3.1 vectors

```json
{
    "dataType": "CVE_RECORD",
    "dataVersion": "5.1",
    "cveMetadata": {
        "cveId": "CVE-2024-3400",
        ...
    },
    "containers": {
        "cna": {
            ...
            "metrics": [
                {
                    "cvssV3_1": {
                        "attackComplexity": "LOW",
                        "attackVector": "NETWORK",
                        "availabilityImpact": "HIGH",
                        "baseScore": 10,
                        "baseSeverity": "CRITICAL",
                        "confidentialityImpact": "HIGH",
                        "integrityImpact": "HIGH",
                        "privilegesRequired": "NONE",
                        "scope": "CHANGED",
                        "userInteraction": "NONE",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                        "version": "3.1"
                    },
                    ...
                }
            ],
            ...
            "providerMetadata": {
                "orgId": "d6c1279f-00f6-4ef7-9217-f89ffe703ec0",
                "shortName": "palo_alto",
                "dateUpdated": "2024-04-19T22:27:27.179Z"
            },
            ...
            "timeline": [
                {
                    "lang": "en",
                    "time": "2024-04-12T06:55:00.000Z",
                    "value": "Initial publication"
                }
            ],
            "title": "PAN-OS: Arbitrary File Creation Leads to OS Command Injection Vulnerability in GlobalProtect",
            ...
        }
    }
}
```

### CNA container - CVSS 3.0 vectors

```json
{
    "dataType": "CVE_RECORD",
    "dataVersion": "5.2",
    "cveMetadata": {
        "cveId": "CVE-2025-9491",
        ...
    },
    "containers": {
        "cna": {
            "providerMetadata": {
                "orgId": "99f1926a-a320-47d8-bbb5-42feb611262e",
                "shortName": "zdi",
                "dateUpdated": "2025-08-26T16:25:15.179Z"
            },
            "title": "Microsoft Windows LNK File UI Misrepresentation Remote Code Execution Vulnerability",
            ...
            "metrics": [
                {
                    ...
                    "cvssV3_0": {
                        "version": "3.0",
                        "vectorString": "CVSS:3.0/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H",
                        "baseScore": 7,
                        "baseSeverity": "HIGH"
                    }
                }
            ]
        }
    }
}
```

### CNA container - CVSS 2.0 vectors

```json
{
    "dataType": "CVE_RECORD",
    "dataVersion": "5.1",
    "cveMetadata": {
        "cveId": "CVE-2014-0883",
        ...
    },
    "containers": {
        "cna": {
            ...
            "metrics": [
                {
                    "cvssV2_0": {
                        "accessComplexity": "MEDIUM",
                        "accessVector": "NETWORK",
                        "authentication": "NONE",
                        "availabilityImpact": "NONE",
                        "baseScore": 4.3,
                        "confidentialityImpact": "NONE",
                        "integrityImpact": "PARTIAL",
                        "vectorString": "AV:N/AC:M/Au:N/C:N/I:P/A:N",
                        "version": "2.0"
                    },
                    ...
                }
            ],
            ...
            "providerMetadata": {
                "orgId": "9a959283-ebb5-44b6-b705-dcc2bbced522",
                "shortName": "ibm",
                "dateUpdated": "2023-11-09T01:18:33.347Z"
            },
            ...
            "title": "IBM Power Hardware Management Console cross-site scripting",
            ...
        }
    }
}
```

## ADP container

- [ADP container - CVSS 4.0 vectors](#adp-container---cvss-4-0-vectors)
- [ADP container - CVSS 3.1 vectors](#adp-container---cvss-3-1-vectors)

### ADP container - CVSS 4.0 vectors

```json
{
    "dataType": "CVE_RECORD",
    "dataVersion": "5.2",
    "cveMetadata": {
        "cveId": "CVE-2025-9491",
        ...
    },
    "containers": {
        "adp": [
            {
                ...
                "metrics": [
                    ...
                    {
                        "cvssV4_0": {
                            "version": "4.0",
                            "baseScore": 4.6,
                            "attackVector": "LOCAL",
                            "baseSeverity": "MEDIUM",
                            "vectorString": "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:A/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N",
                            "userInteraction": "ACTIVE",
                            "attackComplexity": "LOW",
                            "attackRequirements": "NONE",
                            "privilegesRequired": "NONE",
                            "subIntegrityImpact": "NONE",
                            "vulnIntegrityImpact": "LOW",
                            "subAvailabilityImpact": "NONE",
                            "vulnAvailabilityImpact": "NONE",
                            "subConfidentialityImpact": "NONE",
                            "vulnConfidentialityImpact": "NONE"
                        }
                    },
                    ...
                ],
                "title": "CISA ADP Vulnrichment",
                "providerMetadata": {
                    "orgId": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
                    "shortName": "CISA-ADP",
                    "dateUpdated": "2025-12-05T16:28:39.831Z"
                }
            }
        ]
    }
}
```

### ADP container - CVSS 3.1 vectors

```json
{
    "dataType": "CVE_RECORD",
    "dataVersion": "5.1",
    "cveMetadata": {
        "cveId": "CVE-2021-44228",
        ...
    },
    "containers": {
        "adp": [
            ...
            {
                "metrics": [
                    {
                        "cvssV3_1": {
                            "scope": "CHANGED",
                            "version": "3.1",
                            "baseScore": 10,
                            "attackVector": "NETWORK",
                            "baseSeverity": "CRITICAL",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            "integrityImpact": "HIGH",
                            "userInteraction": "NONE",
                            "attackComplexity": "LOW",
                            "availabilityImpact": "HIGH",
                            "privilegesRequired": "NONE",
                            "confidentialityImpact": "HIGH"
                        }
                    }
                ],
                ...
                "timeline": [
                    {
                        "time": "2021-12-10T00:00:00.000Z",
                        "lang": "en",
                        "value": "CVE-2021-44228 added to CISA KEV"
                    }
                ],
                "title": "CISA ADP Vulnrichment",
                "providerMetadata": {
                    "orgId": "134c704f-9b21-4f2e-91b3-4a467353bcc0",
                    "shortName": "CISA-ADP",
                    "dateUpdated": "2025-10-21T23:25:23.121Z"
                }
            }
        ]
    }
}
```
