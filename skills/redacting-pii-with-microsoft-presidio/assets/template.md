# PII Redaction Record

Use this record for every dataset that leaves the organization's control in
redacted form. One record per release.

## 1. Dataset and purpose

| Field | Value |
|-------|-------|
| Dataset / files | |
| Source system | |
| Owner | |
| Recipient | |
| Purpose of sharing | |
| Legal basis / approval | |
| Expected retention at recipient | |

## 2. Authorization

- [ ] The dataset owner approved this release.
- [ ] Privacy/legal reviewed the purpose (DPIA reference: __________).
- [ ] The recipient is covered by a contract or NDA.
- [ ] The original stays in the controlled evidence store; only a copy is redacted.

## 3. Tooling

| Field | Value |
|-------|-------|
| Tool and version | Presidio `presidio-analyzer` __________ / `presidio-anonymizer` __________ |
| spaCy model | |
| Script version / commit | |
| Command | |
| Entity set | |
| Operators per entity | |
| Custom recognizers | |
| Allow-list | |

## 4. Verification

| Check | Result |
|-------|--------|
| Dry-run detection report reviewed | |
| Residual analysis (`--verify`) exit code | |
| Residual entities and justification | |
| Manual review sample size | |
| Reviewer name | |
| Reviewer conclusion | |

Residual is expected when an allow-list keeps a value or when a mask leaves a
recognizable suffix. Record why each residual is acceptable; do not simply
delete the entry.

## 5. Limitations acknowledged

- [ ] Presidio is statistical; undetected PII in free text (addresses, unusual
      name formats, identifiers in prose) is possible.
- [ ] Quasi-identifiers (dates of birth, ZIP codes, rare job titles) may allow
      re-identification even after direct identifiers are removed.
- [ ] The redacted file was spot-checked, not exhaustively reviewed line by line.

## 6. Sign-off

| Role | Name | Date |
|------|------|------|
| Data owner | | |
| Privacy reviewer | | |
| Releasing engineer | | |
