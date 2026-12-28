#!/usr/bin/env python3
# For authorized data-handling and privacy work only.
"""Redact PII from text and log files with Microsoft Presidio.

Wires Presidio's AnalyzerEngine (spaCy NER plus the built-in pattern
recognizers) to its AnonymizerEngine, resolves overlapping detections and
writes a single redacted file or a mirror of a directory tree. A JSON report
records what was removed so the redaction can be reviewed before the output is
shared.

Requires presidio-analyzer, presidio-anonymizer and a spaCy model
(for example en_core_web_sm). See the skill's SKILL.md for installation.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

DEFAULT_MODEL = "en_core_web_sm"
DEFAULT_NEW_VALUE = "<REDACTED>"
BINARY_PROBE_BYTES = 8192
OPERATORS = ("replace", "mask", "hash", "encrypt", "redact")

# The recognizers in the PII set.  spaCy NER also tags DATE_TIME, LOCATION and
# ORGANIZATION by default; those are left out because they are rarely personal
# data on their own and redacting every timestamp makes a log useless.  Pass
# --entities all to run every recognizer.
DEFAULT_ENTITIES = [
    "CREDIT_CARD",
    "CRYPTO",
    "EMAIL_ADDRESS",
    "IBAN_CODE",
    "IP_ADDRESS",
    "MEDICAL_LICENSE",
    "PERSON",
    "PHONE_NUMBER",
    "UK_NHS",
    "US_BANK_NUMBER",
    "US_DRIVER_LICENSE",
    "US_ITIN",
    "US_PASSPORT",
    "US_SSN",
]


def presidio_version() -> str:
    try:
        return version("presidio-analyzer")
    except PackageNotFoundError:
        return "unknown"


def build_analyzer(model: str, language: str) -> AnalyzerEngine:
    """Create an AnalyzerEngine backed by a named spaCy model."""
    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": language, "model_name": model}],
        }
    )
    return AnalyzerEngine(
        nlp_engine=provider.create_engine(),
        supported_languages=[language],
    )


def add_custom_recognizers(analyzer: AnalyzerEngine, specs: list[str]) -> list[str]:
    """Register NAME=REGEX recognizers, e.g. EMPLOYEE_ID=EMP-\\d{6}.

    Returns the entity names so callers can make sure they are analyzed even
    when --entities narrows the run to a fixed list.
    """
    entities = []
    for spec in specs:
        name, separator, regex = spec.partition("=")
        entity = name.strip().upper()
        if not separator or not entity or not regex:
            raise SystemExit(
                f"error: --custom-recognizer expects NAME=REGEX, got {spec!r}"
            )
        analyzer.registry.add_recognizer(
            PatternRecognizer(
                supported_entity=entity,
                name=f"{entity.title().replace('_', '')}Recognizer",
                patterns=[Pattern(name=entity.lower(), regex=regex, score=0.6)],
            )
        )
        entities.append(entity)
    return entities


def resolve_overlaps(results: list) -> list:
    """Merge one entity's overlapping spans, then keep the strongest per span.

    Presidio emits overlapping results: spaCy tags both ``2026-03`` and the
    full timestamp, and the URL recognizer fires inside an email address.  The
    merge step joins results that share an entity type, and the second step
    keeps the highest-scored (then longest) result whenever different entity
    types still overlap, because the anonymizer cannot apply two operators to
    the same characters.
    """
    by_entity: dict[str, list] = {}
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
        if all(
            result.end <= kept.start or result.start >= kept.end
            for kept in accepted
        ):
            accepted.append(result)
    return sorted(accepted, key=lambda r: r.start)


def operator_config(operator: str, args: argparse.Namespace) -> OperatorConfig:
    if operator == "replace":
        return OperatorConfig("replace", {"new_value": args.new_value})
    if operator == "mask":
        if len(args.masking_char) != 1:
            raise SystemExit("error: --masking-char must be exactly one character")
        if args.chars_to_mask < 1:
            raise SystemExit("error: --chars-to-mask must be at least 1")
        return OperatorConfig(
            "mask",
            {
                "masking_char": args.masking_char,
                "chars_to_mask": args.chars_to_mask,
                "from_end": args.mask_from_end,
            },
        )
    if operator == "hash":
        params = {"hash_type": args.hash_type}
        if args.hash_salt:
            if len(args.hash_salt.encode("utf-8")) < 16:
                raise SystemExit("error: --hash-salt must be at least 16 bytes")
            params["salt"] = args.hash_salt
        return OperatorConfig("hash", params)
    if operator == "redact":
        return OperatorConfig("redact", {})
    if operator == "encrypt":
        key = args.encrypt_key or os.environ.get("PRESIDIO_ENCRYPT_KEY")
        if not key:
            raise SystemExit(
                "error: the encrypt operator needs --encrypt-key or "
                "PRESIDIO_ENCRYPT_KEY"
            )
        if len(key.encode("utf-8")) not in (16, 24, 32):
            raise SystemExit(
                "error: the encrypt key must be 16, 24 or 32 bytes "
                "(128, 192 or 256 bits)"
            )
        return OperatorConfig("encrypt", {"key": key})
    raise SystemExit(f"error: unknown operator {operator!r}")


def build_operators(args: argparse.Namespace) -> dict:
    operators = {"DEFAULT": operator_config(args.operator, args)}
    for spec in args.entity_operator or []:
        entity, separator, operator = spec.partition("=")
        entity = entity.strip().upper()
        operator = operator.strip().lower()
        if not separator or not entity or operator not in OPERATORS:
            raise SystemExit(
                "error: --entity-operator expects ENTITY=OPERATOR with "
                f"OPERATOR in {', '.join(OPERATORS)}, got {spec!r}"
            )
        operators[entity] = operator_config(operator, args)
    return operators


def is_binary(path: Path) -> bool:
    with open(path, "rb") as handle:
        return b"\x00" in handle.read(BINARY_PROBE_BYTES)


def read_text_file(path: Path, encoding: str) -> str:
    # newline="" preserves the original line endings instead of normalizing them.
    with open(path, encoding=encoding, newline="") as handle:
        return handle.read()


def write_text_file(path: Path, text: str, encoding: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding=encoding, newline="") as handle:
        handle.write(text)


def iter_inputs(input_path: Path, recursive: bool):
    if input_path.is_file():
        yield input_path
        return
    if input_path.is_dir():
        pattern = "**/*" if recursive else "*"
        for path in sorted(input_path.glob(pattern)):
            if path.is_file():
                yield path
        return
    raise SystemExit(f"error: input not found: {input_path}")


def destination_for(source: Path, input_root: Path, output: Path | None) -> Path | None:
    """Map an input file to its output path (None means stdout)."""
    if output is None:
        return None
    if input_root.is_file():
        return output
    return output / source.relative_to(input_root)


def resolve_entities(value: str | None) -> list[str] | None:
    """Map --entities to a list; None means run every recognizer."""
    if value is None:
        return list(DEFAULT_ENTITIES)
    if value.strip().lower() == "all":
        return None
    entities = [entity.strip().upper() for entity in value.split(",") if entity.strip()]
    return entities or None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Detect and redact PII in text files with Microsoft Presidio. "
            "Writes a JSON report of every entity that was removed."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--input", required=True,
                        help="file or directory to process ('-' for stdin)")
    parser.add_argument("--output", default=None,
                        help="output file/directory; omit for stdout (single file only)")
    parser.add_argument("--recursive", action="store_true",
                        help="recurse into subdirectories when --input is a directory")
    parser.add_argument("--entities", default=None,
                        help="comma-separated entity types, or 'all' (default: the PII set)")
    parser.add_argument("--score-threshold", type=float, default=0.5,
                        help="minimum detection confidence")
    parser.add_argument("--language", default="en", help="language code")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="spaCy model name")
    parser.add_argument("--operator", default="replace", choices=OPERATORS,
                        help="default anonymization operator")
    parser.add_argument("--entity-operator", action="append", metavar="ENTITY=OPERATOR",
                        help="override the operator for one entity (repeatable)")
    parser.add_argument("--new-value", default=DEFAULT_NEW_VALUE,
                        help="replacement text for the replace operator")
    parser.add_argument("--masking-char", default="*", help="character used by the mask operator")
    parser.add_argument("--chars-to-mask", type=int, default=12,
                        help="how many characters the mask operator hides")
    parser.add_argument("--mask-from-end", action="store_true",
                        help="mask from the end of the entity instead of the start")
    parser.add_argument("--hash-type", default="sha256", help="hash used by the hash operator")
    parser.add_argument("--hash-salt", default=None,
                        help="salt for the hash operator; makes hashes stable across runs (min 16 bytes)")
    parser.add_argument("--encrypt-key", default=None,
                        help="key for the encrypt operator (or set PRESIDIO_ENCRYPT_KEY)")
    parser.add_argument("--custom-recognizer", action="append", metavar="NAME=REGEX",
                        help="add a regex recognizer (repeatable)")
    parser.add_argument("--allow-list", action="append", metavar="TEXT",
                        help="exact strings that must never be redacted (repeatable)")
    parser.add_argument("--allow-list-match", default="exact", choices=("exact", "regex"),
                        help="how --allow-list entries are matched against detected spans")
    parser.add_argument("--encoding", default="utf-8", help="text encoding for reads and writes")
    parser.add_argument("--report", default=None, help="write a JSON report to this path")
    parser.add_argument("--dry-run", action="store_true",
                        help="only report detections; write no redacted output")
    parser.add_argument("--verify", action="store_true",
                        help="re-analyze the output and exit 2 if any entity survives")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.dry_run and args.verify:
        raise SystemExit("error: --verify needs the redacted output; drop --dry-run")

    if args.input == "-":
        input_path = None
        sources = [Path("-")]
    else:
        input_path = Path(args.input)
        sources = list(iter_inputs(input_path, args.recursive))

    if not sources:
        raise SystemExit("error: no input files found")

    output = None if args.output in (None, "-") else Path(args.output)
    if output is not None and input_path is not None and input_path.is_dir():
        if output.exists() and not output.is_dir():
            raise SystemExit("error: --output must be a directory when --input is a directory")
    if output is None and (len(sources) > 1 or (input_path is not None and input_path.is_dir())):
        raise SystemExit("error: stdout output only supports a single input file; pass --output")

    analyzer = build_analyzer(args.model, args.language)
    custom_entities = add_custom_recognizers(analyzer, args.custom_recognizer or [])
    anonymizer = AnonymizerEngine()
    operators = build_operators(args)
    entities = resolve_entities(args.entities)
    if entities is not None:
        entities = sorted(set(entities) | set(custom_entities))

    totals: Counter = Counter()
    entries = []
    exit_code = 0

    for source in sources:
        if source == Path("-"):
            text = sys.stdin.read()
            label = "<stdin>"
        else:
            if is_binary(source):
                print(f"skip binary file: {source}", file=sys.stderr)
                entries.append(
                    {
                        "input": str(source),
                        "output": None,
                        "entities": {},
                        "total": 0,
                        "residual": {},
                        "skipped": "binary",
                    }
                )
                continue
            try:
                text = read_text_file(source, args.encoding)
            except UnicodeDecodeError as exc:
                raise SystemExit(
                    f"error: {source} is not valid {args.encoding} "
                    f"({exc.reason} at byte {exc.start}); try --encoding latin-1"
                )
            label = str(source)

        results = resolve_overlaps(
            analyzer.analyze(
                text=text,
                language=args.language,
                entities=entities,
                score_threshold=args.score_threshold,
                allow_list=args.allow_list,
                allow_list_match=args.allow_list_match,
            )
        )
        counts = Counter(result.entity_type for result in results)
        totals.update(counts)

        redacted = None
        residual = {}
        if not args.dry_run:
            redacted = anonymizer.anonymize(
                text=text, analyzer_results=results, operators=operators
            ).text
            if args.verify:
                residual = dict(
                    Counter(
                        result.entity_type
                        for result in resolve_overlaps(
                            analyzer.analyze(
                                text=redacted,
                                language=args.language,
                                entities=entities,
                                score_threshold=args.score_threshold,
                                allow_list=args.allow_list,
                                allow_list_match=args.allow_list_match,
                            )
                        )
                    )
                )
                if residual:
                    exit_code = 2

        destination = destination_for(source, input_path, output) if source != Path("-") else output
        if not args.dry_run:
            if destination is None:
                sys.stdout.write(redacted)
            else:
                write_text_file(destination, redacted, args.encoding)

        entries.append(
            {
                "input": label,
                "output": str(destination) if destination else None,
                "entities": dict(sorted(counts.items())),
                "total": sum(counts.values()),
                "residual": residual,
            }
        )

    report = {
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "presidioVersion": presidio_version(),
        "operator": args.operator,
        "scoreThreshold": args.score_threshold,
        "dryRun": args.dry_run,
        "files": entries,
        "totals": dict(sorted(totals.items())),
    }
    if args.report:
        write_text_file(Path(args.report), json.dumps(report, indent=2) + "\n", "utf-8")

    summary = ", ".join(f"{entity}={count}" for entity, count in sorted(totals.items()))
    print(
        f"processed {len(entries)} file(s); {sum(totals.values())} entity detection(s)"
        + (f" ({summary})" if summary else ""),
        file=sys.stderr,
    )
    if args.verify and exit_code == 2:
        print("verification failed: entities remain in the redacted output", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
