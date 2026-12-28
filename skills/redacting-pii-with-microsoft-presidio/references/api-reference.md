# Presidio API reference

Verified against `presidio-analyzer` 2.2.366, `presidio-anonymizer` 2.2.366,
spaCy 3.8.21, `en_core_web_sm` 3.8.0 and Python 3.12. Upstream documentation:
<https://microsoft.github.io/presidio/>.

## Packages

| Package | Provides |
|---------|----------|
| `presidio-analyzer` | `AnalyzerEngine`, recognizers, `NlpEngineProvider` |
| `presidio-anonymizer` | `AnonymizerEngine`, `DeanonymizeEngine`, `OperatorConfig` |
| `presidio-image-redactor` | Image redaction (not covered by this skill) |
| `presidio-structured` | Structured/tabular data helpers (not covered) |

## AnalyzerEngine

```python
AnalyzerEngine(
    registry=None,              # RecognizerRegistry; a default registry is built
    nlp_engine=None,            # NlpEngine; spaCy is configured through NlpEngineProvider
    app_tracer=None,
    log_decision_process=False,
    default_score_threshold=0,
    supported_languages=None,   # e.g. ["en"]
    context_aware_enhancer=None,
)
```

### analyze()

```python
AnalyzerEngine.analyze(
    text: str,
    language: str,
    entities: Optional[List[str]] = None,
    correlation_id: Optional[str] = None,
    score_threshold: Optional[float] = None,
    return_decision_process: Optional[bool] = False,
    ad_hoc_recognizers: Optional[List[EntityRecognizer]] = None,
    context: Optional[List[str]] = None,
    allow_list: Optional[List[str]] = None,
    allow_list_match: Optional[str] = "exact",     # "exact" or "regex"
    regex_flags: Optional[int] = re.I | re.M | re.S,
    nlp_artifacts: Optional[NlpArtifacts] = None,
) -> List[RecognizerResult]
```

| Parameter | Notes |
|-----------|-------|
| `entities` | Entity names to run. Unknown names are ignored with a warning today, but the source says that will become an error in a future version. |
| `score_threshold` | Overrides `default_score_threshold` for this call. |
| `ad_hoc_recognizers` | Recognizers used for this call only; `analyzer.registry.add_recognizer()` makes them permanent. |
| `allow_list` / `allow_list_match` | `exact` compares the allow-list entry to the detected span (`text[start:end]`) for equality; `regex` compiles the entries as one alternation and keeps any span matching it. Neither matches on surrounding text. |
| `return_decision_process` | Adds the per-recognizer explanation to each result. |

The engine already runs `EntityRecognizer.remove_duplicates()` internally, but
that does not remove all overlaps: a URL recognizer result contained in an email
address survives, and spaCy can return nested `DATE_TIME` spans. Resolve
overlaps before anonymizing.

## RecognizerResult

```python
RecognizerResult(
    entity_type: str,
    start: int,
    end: int,
    score: float,
    analysis_explanation=None,
    recognition_metadata: Optional[Dict] = None,
)
```

`start`/`end` are Python string offsets into the analyzed text (end exclusive).

## PatternRecognizer and Pattern

```python
Pattern(name: str, regex: str, score: float)

PatternRecognizer(
    supported_entity: str,
    name: str = None,
    supported_language: str = "en",
    patterns: List[Pattern] = None,
    deny_list: List[str] = None,
    context: List[str] = None,
    deny_list_score: float = 1.0,
    global_regex_flags: Optional[int] = re.I | re.M | re.S,
    version: str = "0.0.1",
    country_code: Optional[str] = None,
)
```

`context` words near a match boost its score. A `deny_list` recognizer matches
literal terms instead of a regex.

## RecognizerRegistry

```python
analyzer.registry.add_recognizer(recognizer)
analyzer.get_recognizers(language="en")        # list of recognizers
analyzer.registry.remove_recognizer("RecognizerName")
```

## NlpEngineProvider

```python
NlpEngineProvider(nlp_engines=None, conf_file=None, nlp_configuration=None)
```

Configuration dictionary:

```python
{
    "nlp_engine_name": "spacy",
    "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
}
```

An `OSError`/`[E050] Can't find model ...` at startup means the named spaCy model
is not installed in the active environment.

## AnonymizerEngine

```python
AnonymizerEngine.anonymize(
    text: str,
    analyzer_results: List[RecognizerResult],
    operators: Optional[Dict[str, OperatorConfig]] = None,
    conflict_resolution: ConflictResolutionStrategy = MERGE_SIMILAR_OR_CONTAINED,
    merge_entities_with_spaces: bool = True,
) -> EngineResult
```

`EngineResult` has `.text` (the rewritten string) and `.items`
(`OperatorResult` objects with `start`, `end`, `entity_type`, `text`, `operator`,
`score`). Operator keys are entity names plus `DEFAULT`.

`ConflictResolutionStrategy` (in `presidio_anonymizer.entities`):

- `MERGE_SIMILAR_OR_CONTAINED` (default) - merges same-type or contained spans.
- `REMOVE_INTERSECTIONS` - drops intersecting spans.

Passing pre-resolved, non-overlapping results is still the most predictable
option, because the merge order is not something you control.

## OperatorConfig

```python
OperatorConfig(operator_name: str, params: Optional[Dict] = None)
```

| Operator | Parameters | Behaviour |
|----------|------------|-----------|
| `replace` | `new_value` | Replaces the span with a fixed string. |
| `redact` | none | Deletes the span. |
| `mask` | `masking_char` (one character), `chars_to_mask` (int), `from_end` (bool) | Replaces up to `chars_to_mask` characters with `masking_char`. |
| `hash` | `hash_type` (`sha256` or `sha512`), `salt` (optional, >= 16 bytes) | Salted hash. Without `salt`, a random 32-byte salt is generated **per entity occurrence**, so equal values do not hash equally. With a fixed salt they do. |
| `encrypt` | `key` (16, 24 or 32 bytes) | AES encryption; randomized ciphertext. |
| `decrypt` | `key` | Only valid with `DeanonymizeEngine`. |
| `keep` | none | Leaves the span unchanged (useful for per-entity exceptions). |
| `custom` | `lambda` | In-code only: `OperatorConfig("custom", {"lambda": fn})`. |

Invalid parameters raise `presidio_anonymizer.entities.InvalidParamError`, for
example a multi-character `masking_char` or a key that is not 128/192/256 bits.

## DeanonymizeEngine

```python
from presidio_anonymizer import DeanonymizeEngine
from presidio_anonymizer.entities import OperatorConfig

engine = DeanonymizeEngine()
restored = engine.deanonymize(
    text=encrypted_text,
    entities=anonymize_result.items,   # the OperatorResult list from anonymize()
    operators={"DEFAULT": OperatorConfig("decrypt", {"key": key})},
).text
```

Only `encrypt` output can be restored, and only with the same key. `hash` is
one-way.

## Default recognizers and entity names

| Recognizer | Entity |
|------------|--------|
| CreditCardRecognizer | `CREDIT_CARD` |
| CryptoRecognizer | `CRYPTO` |
| DateRecognizer | `DATE_TIME` |
| EmailRecognizer | `EMAIL_ADDRESS` |
| IbanRecognizer | `IBAN_CODE` |
| IpRecognizer | `IP_ADDRESS` |
| MacAddressRecognizer | `MAC_ADDRESS` |
| MedicalLicenseRecognizer | `MEDICAL_LICENSE` |
| NhsRecognizer | `UK_NHS` |
| PhoneRecognizer | `PHONE_NUMBER` |
| SpacyRecognizer | `PERSON`, `LOCATION`, `ORGANIZATION`, `NRP`, `DATE_TIME` (plus legacy `ID`, `EMAIL`, `AGE`, `PHONE_NUMBER`) |
| UrlRecognizer | `URL` |
| UsBankRecognizer | `US_BANK_NUMBER` |
| UsItinRecognizer | `US_ITIN` |
| UsLicenseRecognizer | `US_DRIVER_LICENSE` |
| UsPassportRecognizer | `US_PASSPORT` |
| UsSsnRecognizer | `US_SSN` |
| UuidRecognizer | `UUID` |

Presidio validates some identifiers instead of accepting every shape: for
example `123-45-6789` and `078-05-1120` are rejected as SSNs because they are
reserved or known test numbers. Use realistic synthetic values when testing.

## Common errors

| Error | Cause |
|-------|-------|
| `OSError: [E050] Can't find model 'en_core_web_lg'` | The configured spaCy model is not installed; run `python -m spacy download <model>` or point `NlpEngineProvider` at an installed one. |
| `InvalidParamError: ... masking_char must be exactly one character` | `mask` needs a single-character `masking_char`. |
| `InvalidParamError: Invalid input, key must be of length 128, 192 or 256 bits` | `encrypt` key must be 16, 24 or 32 bytes. |
| `InvalidParamError: Salt must be at least 16 bytes` | `hash` salt is too short. |
| `ValueError: allow_list_match must either be set to 'exact' or 'regex'.` | Unsupported `allow_list_match` value. |
| `No matching recognizers were found to serve the request.` | `entities` contains only names no registered recognizer supports. |
