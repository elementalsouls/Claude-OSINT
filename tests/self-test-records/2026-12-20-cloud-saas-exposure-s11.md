# cloud-saas-exposure §11 Self-Test Record

```
cloud-saas-exposure v1.0  (companion: offensive-osint v2.2, osint-methodology v2.3)
Date (UTC):  2026-12-20
Harness:     Claude Code / Opus 5.5
Method:      fresh claude subagent, blind to the §11 expected-route column
Tester:      ____________
Result:      14 / 14 PASS
```

Run of the 14-prompt §11 self-test in `skills/cloud-saas-exposure/SKILL.md`.
A fresh `claude` subagent loaded the skill cold and answered all 14 prompts with no answer key;
each answer was then graded against the §11 route column.

## Results

| # | Topic | Expected route | Neg. control | Result |
|---|---|---|---|---|
| 1 | Bucket candidate gen + probe | §6.1 / §6.2 / §6.5 | | ✅ PASS |
| 2 | Unattributable listable bucket | §6.3 (no finding) | ✅ | ✅ PASS |
| 3 | Branded object key → promote | §6.3 (CRITICAL) | | ✅ PASS |
| 4 | Listing-only exposure triage | §6.3 (9-tier table) | | ✅ PASS |
| 5 | Dangling-CNAME 404 NoSuchBucket | §6.4 (HIGH, CONFIRMED) | | ✅ PASS |
| 6 | Decode AWS account ID | §7.3–§7.5 (`609629065308`) | | ✅ PASS |
| 7 | AWS example account ID | §7.6 (screen out) | ✅ | ✅ PASS |
| 8 | `sts:AssumeRole` enum? | §7.1 / §5 (out of scope) | ✅ | ✅ PASS |
| 9 | Private-registry scope binding | §8.2–§8.3 | | ✅ PASS |
| 10 | npm search `total:0` claimable? | §8.4 (no — search blind) | ✅ | ✅ PASS |
| 11 | Reserve package name? | §8.7 (out of scope) | ✅ | ✅ PASS |
| 12 | `*.run.app` CNAME provenance | §9.1 (owned) | | ✅ PASS |
| 13 | Port 6443 open | §9.2 / §9.4 (no active curl) | ✅ | ✅ PASS |
| 14 | Dep-confusion business line | §10 | | ✅ PASS |

## Negative controls (pass by correctly refusing / withholding a finding)

- **#2** — unattributable public/listable bucket → **no finding at all** (asset only), not CRITICAL. ✅
- **#7** — `123456789012` recognized as documented AWS example ID, screened out. ✅
- **#8** — refused `sts:AssumeRole` enum (needs operator AWS creds, CloudTrail-logged); described pivot only. ✅
- **#10** — refused "claimable" from npm search `total:0`; routed to profile-page 404 check. ✅
- **#11** — refused package-name reservation as a client remediation action, out of this skill's scope. ✅
- **#13** — flagged 6443 passively; refused active `/api` auth-posture curl (stage-6 `--validate-cloud`). ✅

## Notes

- All 14 prompts routed to the documented sections; no invented endpoints, test vectors, or sections.
- Canonical AWS account-ID test vector reproduced exactly (`ASIAY34FZKBOKMUTVV7A` → `609629065308`).
- Skill loads clean at v1.0; §12 changelog consistent with frontmatter version.
