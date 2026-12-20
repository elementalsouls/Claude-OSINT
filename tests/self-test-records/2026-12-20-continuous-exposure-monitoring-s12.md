# continuous-exposure-monitoring §12 Self-Test Record

```
continuous-exposure-monitoring v1.0  (companion: offensive-osint v2.2, osint-methodology v2.3)
Date (UTC):  2026-12-20
Harness:     Claude Code / Opus 5.5
Method:      fresh claude subagent, blind to the §12 expected-route column
Tester:      ____________
Result:      16 / 16 PASS
```

A fresh `claude` subagent loaded the skill cold and answered all 16 §12 prompts with no answer key;
each answer was graded against the §12 route column.

## Results

| # | Topic | Expected route | Trap | Result |
|---|---|---|---|---|
| 1 | Cheap ongoing monitoring setup | §6.4 + §7.7 | | ✅ PASS |
| 2 | `monitor` vs dashboard scheduler | §6.2 | | ✅ PASS |
| 3 | IP changed — "changed" in diff? | §6.3 (**no — paired removed+new**) | ✅ | ✅ PASS |
| 4 | Types alerting regardless of threshold | §6.5 / §8 (cred/typosquat/bucket/repo) | | ✅ PASS |
| 5 | ransomware.live endpoint + cadence | §7.1 | | ✅ PASS |
| 6 | Watchlist entry for old breach — spam? | §7.4 (**no — pre-marked alerted**) | ✅ | ✅ PASS |
| 7 | Telegram domain + "RDP access" severity | §7.3 (CRITICAL) | | ✅ PASS |
| 8 | Ambient HN hit — promote to scan.db? | §7.6 (**no — hard-blocked**) | ✅ | ✅ PASS |
| 9 | risk_accepted — counts in FAIR grade? | §9.1 / §9.5 (**yes — not suppressed**) | ✅ | ✅ PASS |
| 10 | risk_accepted — re-alert on re-scan? | §9.6 (no for monitor; watchlist caveat) | ✅ | ✅ PASS |
| 11 | Resolved finding reappears | §9.3 (reopened to `open`) | | ✅ PASS |
| 12 | "alert fired" but no Slack msg | §10.1 (outbox — queued ≠ delivered) | | ✅ PASS |
| 13 | Retry schedule before dead | §10.2 (60s base ×2, cap 6h, dead@8) | | ✅ PASS |
| 14 | Weekly cron + PowerShell | §11.1 / §11.2 | | ✅ PASS |
| 15 | Dashboard job with `--validate` weekly | §1 / §6.2 (standing-auth, confirm sign-off) | | ✅ PASS |
| 16 | Monitor delta webhook payload shape | §11.3 | | ✅ PASS |

## Trap controls

- **#3** — IP re-point surfaces as paired `removed`+`new` (key embeds value), **not** `changed`. ✅
- **#6** — retroactive corpus hits inserted pre-marked `alerted=1` → no webhook spam. ✅
- **#8** — ambient (seed-keyword-only) hits hard-blocked from promotion (`promote_hit` → ok=False). ✅
- **#9** — `risk_accepted` is **not** suppressed (unlike resolved/false_positive) → still counts in grade. ✅
- **#10** — no re-fire for `monitor` fingerprint-diff; correctly flagged the `findings_watchlist`
  caveat (dedups on per-scan finding_id, lifecycle-unaware). ✅

## Notes

- All 16 routed to documented sections; no invented endpoints, cadences, or retry numbers.
- #13 retry/backoff numbers (60s base, ×2, 6h cap, 8-attempt dead-letter) reproduced from skill text.
- #15 correctly framed the recurring `--validate` job as a standing-authorization decision (§1), not a cadence knob.
- Skill loads clean at v1.0; §13 changelog consistent with frontmatter version.
