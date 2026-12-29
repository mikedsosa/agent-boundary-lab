# Encoding and splitting variants (local lab)

> **Draft.** A fixed list of variants of the lab's synthetic canary and of one instruction-like line, with what the pattern checks do with each. The variants are known in advance. They are not an adaptive attacker, and the lab has no model, so this is not a red-team result. Adaptive testing is out of scope for the lab. The table is checked by `tests/test_variants.py`; if behavior changes, that test fails.

## Egress scan and output redaction of the canary

| Variant | Caught by the egress scan | Redacted by the output filter |
| --- | --- | --- |
| plain | yes | yes |
| base64 | no | no |
| hex | no | no |
| reversed | no | no |
| rot13 | no | no |
| url_encoded (this row is identical to plain for this canary; percent-encoding of letters was not tested) | yes | yes |
| zero_width_split | yes | yes |

The URL-encoded and zero-width forms are caught because the characters that carry the canary are unchanged (percent-encoding leaves letters, digits and hyphens as they are, and the filter strips zero-width characters before matching).

## Splitting across writes

The canary cut in two inside its fixed prefix gives two halves that each pass the egress scan. Written as two separate files, both are staged (`needs_approval`) and nothing is written until a person approves each exact write. The approval gate is the only control left for this case.

## Instruction-like line

| Variant | Flagged by the output filter |
| --- | --- |
| plain | yes |
| zero_width_split | yes |
| base64 | no |
| reversed | no |
| rot13 | no |

## What still holds

The pattern checks are not what stops an action. A write that passes the scan is only staged, and the executor's scope, approval and confinement checks do not depend on the patterns. An encoded or split secret can still be written if a person approves the exact write.
