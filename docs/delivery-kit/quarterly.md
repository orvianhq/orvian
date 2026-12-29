# Quarterly policy and configuration review

Client [alias] · Quarter [ ] · Reviewed [date] · Owner [role] · Prior report [ID]  
Decision [retain / adjust / pause] for [aliases] because [key evidence].  
Reviewed [n/total] · Unknown or incomplete [IDs and reason] · Sample retests [IDs, exits].

## Drift since handover

Group unchanged aliases. Repeat for each distinct change. Record the previous and current state, including any loss of coverage.

| Aliases | Area | Prior → current | Impact and decision |
| --- | --- | --- | --- |
| [ ] | Manager, lockfile count, removals, mirrors | [ ] | [ ] |
| [ ] | Threshold, integrity, allowed/denied hosts | [ ] | [ ] |
| [ ] | Action pins, digest, permissions, triggers, required job | [ ] | [ ] |
| [ ] | New, resolved and still open findings by rule | [ ] | [ ] |

## Exceptions and adjustments

| Repo / exception ID | Rule and rationale | Keep, narrow or remove | Approver / due |
| --- | --- | --- | --- |
| [ ] | [scope still matches?] | [ ] | [ ] |

Next quarter [priority change / aliases / owner / date / expected sample result].  
Remaining gaps [unknowns and follow-up]. Offline review excludes OSV and npm metadata.  
Report delivered [date] · Post-handoff call [date / attendees] · Decisions [ ] · Next review [date].

---

**Preparation for the client** · Remove this section before delivery. Repeat intake in the original order. Compare the prior and current policy, workflow and branch settings locally. From the clones' parent run `node "$ORVIAN" review markdown api@FULL_PREVIOUS_SHA web@FULL_PREVIOUS_SHA` with each alias's own previous 40-character revision. Share only sanitized counts, drift and exception IDs. Both inventories use today's policy. Record unavailable history as unknown even on exit 0. Separate file removals from resolved findings. Recheck PR-only changes with the sample workflow.
