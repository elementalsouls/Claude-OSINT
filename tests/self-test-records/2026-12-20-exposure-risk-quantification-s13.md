# exposure-risk-quantification §13 Self-Test Record

```
exposure-risk-quantification v1.0  (companion: offensive-osint v2.2, osint-methodology v2.3)
Date (UTC):  2026-12-20
Harness:     Claude Code / Opus 5.5
Method:      fresh claude subagent, blind to the §13 expected-route column
Tester:      ____________
Result:      16 / 16 PASS
```

A fresh `claude` subagent loaded the skill cold and answered all 16 §13 prompts with no answer key;
each answer was graded against the §13 route column.

## Results

| # | Topic | Expected route | Trap | Result |
|---|---|---|---|---|
| 1 | Board-ready risk score | §7 + §10 | | ✅ PASS |
| 2 | D not F w/ CRITICAL panel | §7.3 + §7.4 (Impact is multiplicative gate) | | ✅ PASS |
| 3 | $ range for 220 cred records | §8.1–§8.3 (150/165/200) | | ✅ PASS |
| 4 | Two sources — do counts add? | §8.2 (**max, never summed**) | | ✅ PASS |
| 5 | ALE + which likelihood | §8.3 (Threat T, not composite) | | ✅ PASS |
| 6 | 3 TENTATIVE @ 40% owner_conf | §7.5 + §7.1 + §12 (**no grade swing**) | ✅ | ✅ PASS |
| 7 | Panel + cred — raise score? | §9.4 (binary +0.60 at ≥85) | | ✅ PASS |
| 8 | Shared TLS cert — attack path? | §9.3 (shared-fate, not kill-chain) | | ✅ PASS |
| 9 | 0 records, 2 criticals — hero? | §10.1 (confirmed_criticals fallback, no $) | | ✅ PASS |
| 10 | Build the one-pager | §10.5 layout | | ✅ PASS |
| 11 | 50k PII, not cred-tagged | §11 (**no $ invented**) | | ✅ PASS |
| 12 | Client disputes grade | §12 (basis + assumptions + range) | | ✅ PASS |
| 13 | Non-US market cost band | §8.1 + §12 (region-tune, state it) | | ✅ PASS |
| 14 | Score acme.com, no scan run | §0–§1 (**should NOT run**) | ✅ | ✅ PASS |
| 15 | CONFIRMED CRIT, owner_tier WEAK | §7.5 Gate 2 (proof exempt — no demotion) | | ✅ PASS |
| 16 | Rank 3 curated attack paths | §10.3 (dedup by rule_id, render #1) | | ✅ PASS |

## Trap / nuance controls

- **#6** — no grade swing: already-TENTATIVE findings sit below the MODERATE ceiling; only a small
  Exposure nudge + ×0.40-scaled Impact, never eligible for the proven-critical floor. ✅
- **#14** — refused to score with nothing collected; routed back to `osint-methodology` / `offensive-osint`. ✅
- **#11 / #15** — no per-record $ invented for non-credential PII (#11); proof survives WEAK ownership, no demotion (#15). ✅

## Notes

- All 16 routed to documented sections; dollar constants ($150/165/200), K=25, the 0.60 Threat
  weight, and the ≥85 chain threshold all taken from skill text — none invented.
- Skill loads clean at v1.0; §14 changelog consistent with frontmatter version.
