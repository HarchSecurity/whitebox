
---
license: other
license_name: harch-security-proprietary-weights
license_link: https://harchsecurity.tech
base_model: harch-zero-v0.1
tags: [code-audit, sast, security, llm]
---

# Model card — harch-whitebox-v0.1

## Intended use
White-box code auditing: CWE identification, severity reasoning, remediation
drafting, semgrep-finding triage (true/false positive classification).

## Out-of-scope use
Anything other than code the operator is authorized to analyze; generation of
obfuscated malware; bypassing licensing controls of audited software.

## Weights & access
The weights of this specialist model are **proprietary Harch Security
property** and are never published, mirrored or redistributed. The harness
in this repository is open tooling (Apache-2.0), but the model itself is
served only through Harch-operated protected endpoints
([HarchSecurity/infra](https://github.com/HarchSecurity/infra)) under the
HARCH-ZERO Model Access Agreement.

## Relation to HARCH-ZERO
LoRA adapter on HARCH-ZERO v0.1, trained on curated audit pairs
(function -> finding JSON) produced by HarchSecurity/datasets.

## Evaluation
HarchSecBench `secure_code`, `cwe_id`, `vuln_classify` (HarchSecurity/evals).
Published per release.
