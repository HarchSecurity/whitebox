
---
license: apache-2.0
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

## Relation to HARCH-ZERO
LoRA adapter on HARCH-ZERO v0.1, trained on curated audit pairs
(function -> finding JSON) produced by HarchSecurity/datasets.

## Evaluation
HarchSecBench `secure_code`, `cwe_id`, `vuln_classify` (HarchSecurity/evals).
Published per release.
