---
name: redacting-pii-with-microsoft-presidio
description: >-
  Redacts PII from text, logs and documents with Microsoft Presidio's AnalyzerEngine
  and AnonymizerEngine, combining spaCy NER with email, phone, credit-card, SSN, IP
  and IBAN recognizers, resolving overlapping spans, and applying replace, mask, hash
  or encrypt operators per entity. Use when sanitizing logs or datasets before
  sharing, or when verifying that redaction removed every detected entity. Keywords:
  presidio, PII, de-identification, anonymization. Do not use for Microsoft Purview
  DLP policy administration - use implementing-data-loss-prevention-with-microsoft-purview;
  for GDPR data-subject requests use implementing-gdpr-data-subject-access-request.
domain: cybersecurity
subdomain: data-protection
tags:
- PII
- Microsoft-Presidio
- data-redaction
- anonymization
- de-identification
- privacy
version: 1.0
author: Torch4084
license: Apache-2.0
nist_csf:
- PR.DS-01
- PR.DS-02
- PR.DS-10
mitre_attack:
- T1530
- T1567
- T1048
- T1005
---
# Redacting PII with Microsoft Presidio

Microsoft Presidio is an open-source, local-first PII detection and anonymization
framework. It splits the problem in two: an `AnalyzerEngine` finds entities
(regular expressions for structured identifiers, spaCy NER for names, and
checksum or context logic for card numbers and phones), and an
`AnonymizerEngine` rewrites the spans the analyzer returned. Nothing leaves the
machine, which is what makes it suitable for production logs and customer data.

## When to Use

- Sanitizing application logs, support tickets, crash dumps or CSV exports before they are shared with a vendor, attached to a bug report, or committed to a test fixture.
- Building a de-identification step for an analytics or machine-learning pipeline where names, emails, phone numbers, card numbers and account identifiers must not reach the training set.
- Pseudonymizing values consistently (a salted hash) so records can still be joined without exposing the original.
- Auditing a dataset for PII that a regex sweep would miss - Presidio combines pattern recognizers with NER and context words.
- Adding organization-specific identifiers (employee IDs, ticket IDs, internal account numbers) through a custom `PatternRecognizer`.

**Do not use** as the only control before releasing a dataset externally. Presidio is statistical: addresses, unusual name formats, and identifiers embedded in free text can be missed. Pair it with a human review of the residual output and a formal release process.

## Prerequisites

- Python 3.11-3.14 (the Presidio 2.2.x line requires `>=3.11,<3.15`; tested here on 3.12) and `pip`.
- No cloud account, credentials or paid licence - Presidio runs offline after the packages and the spaCy model are installed.
- A copy of the data you are redacting. Work on copies; never point the tool at the only copy of a file it will overwrite.
- Legal or privacy sign-off for the dataset, and a documented purpose for processing it (for example a DPIA under GDPR Article 35).
- Roughly 250 MB of disk for the virtual environment, spaCy and the small English model.

## Workflow

### Step 1: Install Presidio and a spaCy model

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install "presidio-analyzer>=2.2,<3" "presidio-anonymizer>=2.2,<3"
python -m spacy download en_core_web_sm
```

`en_core_web_sm` is the 13 MB English pipeline. Presidio's documentation often
shows `en_core_web_lg`, which is several hundred MB; `sm` is enough for the
`PERSON` entity and keeps the install small. Choose a different model for other
languages (`es_core_news_sm`, `de_core_news_sm`, ...) and pass the matching
language code.

### Step 2: Configure the NLP engine

Presidio's default configuration looks for the large model, so point it at the
model you installed:

```python
from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

provider = NlpEngineProvider(
    nlp_configuration={
        "nlp_engine_name": "spacy",
        "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
    }
)
analyzer = AnalyzerEngine(
    nlp_engine=provider.create_engine(),
    supported_languages=["en"],
)
```

### Step 3: Analyze a sample and read the detections

```python
text = (
    'Contact Jane Doe at jane.doe@example.com or +1 415 555 0132. '
    'Card 4111 1111 1111 1111 belongs to her.'
)
results = analyzer.analyze(text=text, language="en", score_threshold=0.5)
for result in sorted(results, key=lambda r: r.start):
    print(result.entity_type, round(result.score, 2), repr(text[result.start:result.end]))
```

```
PERSON 0.85 'Jane Doe'
EMAIL_ADDRESS 1.0 'jane.doe@example.com'
URL 0.5 'example.com'
PHONE_NUMBER 0.4 '+1 415 555 0132'
CREDIT_CARD 1.0 '4111 1111 1111 1111'
```

Two things are visible in that output. The bare phone number scores exactly
`0.4` because it has no context word ("phone", "call") - lower
`--score-threshold` to `0.4` if you need it. And the URL recognizer fires inside
the email address, producing an overlapping span. Overlaps are the normal case,
not an exception.

Useful `analyze()` parameters:

| Parameter | Effect |
|-----------|--------|
| `entities` | Restrict to a list such as `["EMAIL_ADDRESS", "PERSON"]`. Default is every recognizer. |
| `score_threshold` | Drop low-confidence detections. `0.5` is a sane start; spaCy NER scores are typically `0.85`. |
| `allow_list` | Exact strings that must never be flagged. Matching is against the detected span, not the surrounding text. |
| `ad_hoc_recognizers` | One-off recognizers for this call instead of registering them globally. |
| `context` | Extra context words that raise the score of context-sensitive recognizers. |

### Step 4: Merge overlapping spans before anonymizing

The anonymizer applies one operator per span, so overlapping results have to be
resolved first. Merge results that share an entity type (spaCy may return both
`2026-03` and the full timestamp), then keep the highest-scored span where
different types still overlap:

```python
from presidio_analyzer import RecognizerResult

def resolve_overlaps(results):
    by_entity = {}
    for result in results:
        by_entity.setdefault(result.entity_type, []).append(result)

    merged = []
    for entity, group in by_entity.items():
        group.sort(key=lambda r: (r.start, r.end))
        current = group[0]
        for nxt in group[1:]:
            if nxt.start <= current.end:
                current = RecognizerResult(
                    entity_type=entity,
                    start=current.start,
                    end=max(current.end, nxt.end),
                    score=max(current.score, nxt.score),
                )
            else:
                merged.append(current)
                current = nxt
        merged.append(current)

    accepted = []
    for result in sorted(merged, key=lambda r: (-r.score, -(r.end - r.start), r.start)):
        if all(result.end <= kept.start or result.start >= kept.end for kept in accepted):
            accepted.append(result)
    return sorted(accepted, key=lambda r: r.start)
```

### Step 5: Anonymize with operators

```python
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

anonymizer = AnonymizerEngine()
redacted = anonymizer.anonymize(
    text=text,
    analyzer_results=resolve_overlaps(results),
    operators={
        "DEFAULT": OperatorConfig("replace", {"new_value": "<REDACTED>"}),
        "EMAIL_ADDRESS": OperatorConfig("mask", {"masking_char": "*",
                                                 "chars_to_mask": 5,
                                                 "from_end": False}),
        "PHONE_NUMBER": OperatorConfig("hash", {"hash_type": "sha256",
                                                "salt": "a-stable-16-byte-salt"}),
    },
).text
```

| Operator | Parameters | Use for |
|----------|------------|---------|
| `replace` | `new_value` | Default redaction with a fixed marker. |
| `mask` | `masking_char`, `chars_to_mask`, `from_end` | Keeping a recognisable suffix, e.g. the last four card digits. |
| `hash` | `hash_type` (`sha256`/`sha512`), `salt` | Pseudonyms. Without a salt Presidio generates a random 32-byte salt **per entity**, so the same value hashes differently on every occurrence; pass a salt of at least 16 bytes for stable, joinable pseudonyms. |
| `encrypt` | `key` (16, 24 or 32 bytes) | Reversible pseudonymization; decrypt with `DeanonymizeEngine` and the same key. The ciphertext is randomized, so it is not joinable. |
| `redact` | none | Delete the span entirely. |

The `DEFAULT` entry applies to every entity that has no specific entry.

### Step 6: Add a custom recognizer for internal identifiers

```python
from presidio_analyzer import Pattern, PatternRecognizer

employee_id = PatternRecognizer(
    supported_entity="EMPLOYEE_ID",
    name="EmployeeIdRecognizer",
    patterns=[Pattern(name="employee-id", regex=r"EMP-\d{6}", score=0.6)],
)
analyzer.registry.add_recognizer(employee_id)
```

Add context words (`context=["employee", "staff"]`) if the score needs a boost,
and keep the regex anchored on a distinctive prefix so it does not match
ordinary numbers.

### Step 7: Batch-redact files with the bundled script

`scripts/process.py` wraps the steps above: it builds the analyzer, registers
custom recognizers, resolves overlaps, applies operators, writes a JSON report
and optionally re-analyzes its own output.

```bash
# Dry run first: see what would be removed, write nothing.
python scripts/process.py \
  --input ./logs --recursive --dry-run \
  --report detection-preview.json

# Redact a directory, keep a report, and verify the output.
python scripts/process.py \
  --input ./logs --output ./logs-redacted --recursive \
  --custom-recognizer 'EMPLOYEE_ID=EMP-\d{6}' \
  --allow-list 'contact=soc@example.com' \
  --report redaction-report.json --verify

# Pseudonymize emails consistently across files with a stable salt.
python scripts/process.py \
  --input ./tickets.csv --output ./tickets-pseudonymized.csv \
  --entities EMAIL_ADDRESS,PHONE_NUMBER \
  --operator hash --hash-salt 'a-stable-16-byte-salt'

# Mask card numbers and redact everything else.
python scripts/process.py \
  --input ./payments.log --output ./payments-redacted.log \
  --operator replace --entity-operator CREDIT_CARD=mask
```

The default entity set is the PII recognizers (cards, crypto addresses, email,
IBAN, IP, medical licence, person, phone, NHS number, US bank/driver licence/ITIN/passport/SSN).
`--entities all` also runs the spaCy types (`DATE_TIME`, `LOCATION`,
`ORGANIZATION`, `NRP`) and the URL/MAC/UUID recognizers - useful for discovery,
noisy for logs.

### Step 8: Verify before the data leaves your control

1. Read the JSON report: per-file entity counts and any `residual` entries.
2. `--verify` re-analyzes the output and exits `2` when an entity is still detected. A residual is a signal, not a verdict: a masked email can still look like an email, which is exactly what you want to know before sharing.
3. Diff the input and output sizes. A file that shrank to nothing was over-redacted; a file with unchanged size and no detections may contain PII Presidio does not model.
4. Manually read a sample of the redacted output. Addresses, names in non-Western order, and identifiers inside prose are the common misses.
5. Redaction is not anonymization. A pseudonymized dataset can still be re-identified by joining on quasi-identifiers (date of birth, ZIP, rare job title); evaluate that separately if the release is public.

## Key Concepts

| Concept | Meaning |
|---------|---------|
| **AnalyzerEngine** | Runs the recognizer registry over text and returns `RecognizerResult` spans (entity type, start, end, score). |
| **RecognizerRegistry** | The set of recognizers in use. Add a `PatternRecognizer` to extend detection. |
| **PatternRecognizer** | Regex- or deny-list-based recognizer with a per-pattern confidence score and optional context words. |
| **NlpEngine** | spaCy (or Transformers) pipeline that provides tokens and NER. Configured through `NlpEngineProvider`. |
| **RecognizerResult** | One detection: `entity_type`, `start`, `end`, `score`. Offsets index the original string. |
| **AnonymizerEngine** | Applies `OperatorConfig` operators to the spans and returns `EngineResult.text` plus per-span items. |
| **OperatorConfig** | Operator name plus parameters, keyed by entity type or `DEFAULT`. |
| **allow_list** | Exact detected strings to leave untouched - not substrings, not surrounding text. |
| **Overlap resolution** | Merging or discarding intersecting spans so each character has one operator. |
| **Residual analysis** | Re-running the analyzer on the redacted text to prove nothing detectable survived. |
| **Pseudonymization vs anonymization** | Hash/encrypt produce pseudonyms that are reversible or linkable; true anonymization also removes quasi-identifiers. |

## Tools & Systems

| Tool | Role |
|------|------|
| **Microsoft Presidio** (`presidio-analyzer`, `presidio-anonymizer`) | Detection and anonymization engines. Open source, MIT licence. |
| **spaCy** + `en_core_web_sm` | Tokenization and NER backend. |
| **PowerShell / Bash** | File handling around the Python pipeline. |
| **JSON report** | Audit trail of what was detected and removed per file. |

Documentation: <https://microsoft.github.io/presidio/> and
<https://github.com/microsoft/presidio> (analysis, anonymization, supported
entities and customization guides).

## Common Scenarios

**Vendor support bundle.** Run the dry run, allow-list the vendor's own contact address, then redact with `--verify`. Attach the report to the ticket so the reviewer can see every entity removed.

**Test fixtures from production data.** Use a salted hash for emails and account numbers so tests stay joinable, and `replace` for free-text names. Commit only the redacted fixture, never the original.

**Dataset release review.** Run `--entities all --dry-run` to inventory everything Presidio can see, then decide entity by entity what is a quasi-identifier rather than blindly redacting dates and locations.

**Incident evidence sharing.** Keep the original in a secure evidence store, redact a copy for the report, and record the tool version (`presidioVersion` in the report) so the redaction is reproducible.

**Custom identifier leak.** When an internal ID format appears in logs, add a `PatternRecognizer` with a distinctive regex instead of a broad `\d+` pattern that would swallow timestamps and HTTP status codes.

## Output Format

The script writes the redacted text to `--output` (or stdout for a single file) and, with `--report`, a JSON document:

```json
{
  "generatedAt": "2026-12-21T00:00:00+00:00",
  "presidioVersion": "2.2.366",
  "operator": "replace",
  "scoreThreshold": 0.5,
  "dryRun": false,
  "files": [
    {
      "input": "logs/app.log",
      "output": "logs-redacted/app.log",
      "entities": {"CREDIT_CARD": 1, "EMAIL_ADDRESS": 2, "PERSON": 1},
      "total": 4,
      "residual": {}
    }
  ],
  "totals": {"CREDIT_CARD": 1, "EMAIL_ADDRESS": 2, "PERSON": 1}
}
```

Exit codes: `0` success, `1` error, `2` verification found residual entities.
