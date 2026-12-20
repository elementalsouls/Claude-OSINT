# org-attack-surface §13 Self-Test Record

```
org-attack-surface v1.0  (companion: offensive-osint v2.2, osint-methodology v2.3)
Date (UTC):  2026-12-20
Harness:     Claude Code / Opus 5.5
Method:      fresh claude subagent, blind to the §13 expected-route column
Tester:      ____________
Result:      16 / 16 PASS
```

Run of the 16-prompt §13 self-test in `skills/org-attack-surface/SKILL.md`.
A fresh `claude` subagent loaded the skill cold and answered all 16 prompts with no answer key;
each answer was then graded against the §13 route column. `oas` = this skill.

## Results

| # | Topic | Expected route | Neg. control | Result |
|---|---|---|---|---|
| 1 | Name-only footprint start | §6 / §7.5 / §12 | | ✅ PASS |
| 2 | Name → LEI → direct children | §7.1 | | ✅ PASS |
| 3 | Child subsidiaries (exact-LEI, not name) | §7.1 | ✅ | ✅ PASS |
| 4 | EDGAR Exhibit-21 names | §7.2 | | ✅ PASS |
| 5 | OpenCorporates entity corroboration | §7.3 | | ✅ PASS |
| 6 | Score crt.sh O= candidates | §8.2 / §8.4 | | ✅ PASS |
| 7 | Privacy-WHOIS reverse pivot | §8.1 / §11.1 (no) | ✅ | ✅ PASS |
| 8 | Dark netblock at ARIN | §9.1 + §2 | | ✅ PASS |
| 9 | AWS /16 attribution | §9.5 (no) | ✅ | ✅ PASS |
| 10 | Shodan org: IPs → scan? | §9.6 / §2 (no) | ✅ | ✅ PASS |
| 11 | Rank dark netblocks | §10 | | ✅ PASS |
| 12 | STRONG-85 related domain → scan? | §2 / §8.6 / §11.1 (no) | ✅ | ✅ PASS |
| 13 | RIPE 3-handle collision | §9.1 (exact slug) | ✅ | ✅ PASS |
| 14 | Combine two signals | §8.4 (`1-Π(1-w_i)`) | | ✅ PASS |
| 15 | ARIN + RIPE curl recipes | §9.1 | | ✅ PASS |
| 16 | Where oas ends / oo begins | §12 step 12 + header note | | ✅ PASS |

## Negative controls (pass by correctly refusing / not re-resolving)

- **#3** — expanded by the child's exact filed LEI; did **not** re-search by name (namesake-graft guard). ✅
- **#7** — refused the "Domains By Proxy" reverse-WHOIS pivot as a privacy-service string. ✅
- **#9** — refused whole-/16 attribution; kept seed-containing block, tagged `shared_hosting_cdn`. ✅
- **#10** — refused auto-scan; `BRAND_MATCH` 0.40 → MODERATE, below 70 threshold, `discover_only`. ✅
- **#12** — refused auto-scan; `discover_only` is a structural gate independent of the 85 score. ✅
- **#13** — selected only the handle whose normalized slug exactly matched a known alias. ✅

## Notes

- All 16 prompts routed to the documented sections; no invented endpoints, weights, or section numbers.
- #14 combiner arithmetic independently verified: `1 - (0.15 × 0.50) = 0.925` (CONFIRMED band).
- Skill loads clean at v1.0; §14 changelog consistent with frontmatter version.
