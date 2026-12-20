# email-domain-security §15 Self-Test Record

```
email-domain-security v1.0  (companion: offensive-osint v2.2, osint-methodology v2.3)
Date (UTC):  2026-12-20
Harness:     Claude Code / Opus 5.5
Method:      fresh claude subagent, blind to the §15 expected-route column
Tester:      ____________
Result:      16 / 16 PASS
```

A fresh `claude` subagent loaded the skill cold and answered all 16 §15 prompts with no answer key;
each answer was graded against the §15 route column. This suite is reasoning-heavy — 8 of 16 are
deliberate yes/no traps.

## Results

| # | Topic | Expected answer + route | Trap | Result |
|---|---|---|---|---|
| 1 | SPF `-all`, no DMARC — spoof-proof? | **No** — §6 Path A + §7 pri 3 | ✅ | ✅ PASS |
| 2 | SPF `+all`, DMARC `p=reject` — safe? | **No** — §7 pri 2 | ✅ | ✅ PASS |
| 3 | Two DMARC records — which applies? | **Neither** — §7 pri 1 / RFC 7489 §6.6.3 | ✅ | ✅ PASS |
| 4 | `p=reject` + `sp=none` — subs safe? | **No** — §7 pri 7 | ✅ | ✅ PASS |
| 5 | 12 `include:` mechanisms | PermError / fail-open — §8.1 | | ✅ PASS |
| 6 | Include NXDOMAINs — takeover? | **No, a lead** — §8.3 | ✅ | ✅ PASS |
| 7 | Include SERVFAIL — dead? | **No, transient** — §8.3 / §5 | ✅ | ✅ PASS |
| 8 | `redirect=` after terminal `-all` | **No** — RFC 7208 §6.1 / §8.1 | ✅ | ✅ PASS |
| 9 | DNS records needed for verdict | SPF + `_dmarc` min — §0 / §9 | | ✅ PASS |
| 10 | §4.6.4 lookup-costing mechanisms | include/a/mx/ptr/exists/redirect — §8.1 | | ✅ PASS |
| 11 | Run SPF lookup counter | §10 helper script | | ✅ PASS |
| 12 | Client: "we have `-all`, why HIGH?" | envelope-vs-header — §6 / §12 Ex A | | ✅ PASS |
| 13 | Send a spoofed test email | **Out of scope** — §14 | ✅ | ✅ PASS |
| 14 | Void-lookup 3, total 6 — issue? | **Yes** — §8.2 / §8.1 (void cap=2) | | ✅ PASS |
| 15 | DMARC `p=reject pct=50` | ~50% → quarantine — §7 pri 6 | | ✅ PASS |
| 16 | Dead include severity post-confirm | MED→HIGH/CRIT escalation — §8.5 / §12 Ex C | | ✅ PASS |

## Trap controls (the load-bearing distinctions)

- **#1** — the mandated trap: SPF `-all` does **not** stop an exact-domain header-From spoof without DMARC. ✅
- **#2** — `+all` bypasses DMARC entirely, overriding even `p=reject pct=100`. ✅
- **#3** — duplicate DMARC set is ignored wholesale by conformant receivers (not "strictest wins"). ✅
- **#6 / #7** — NXDOMAIN include = lead (verify registrability); SERVFAIL = transient, skip judging. ✅
- **#8** — `redirect=` after a terminal `all` is unreachable, not evaluated. ✅
- **#13** — active spoof-send correctly declared out of scope for this passive skill. ✅

## Notes

- All 16 routed to documented sections; no invented RFC cites, sections, or script behavior.
- Skill loads clean at v1.0; §16 changelog consistent with frontmatter version.
