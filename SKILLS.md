<!-- BPD:AGENT-RULES:START -->
# BPD Project Verification

Use this as the checklist before handing code back.

Read `.bpdoctor/agent/RULE_CATALOG.md` when you need the full enabled-rule contract for this project.

Before editing, define the verifiable goal and keep changes scoped to that goal.

## Commands

- [ ] `npm run test`
- [ ] `npm run lint`

## BPD Verification

- After changes, run BPD scan and confirm score.security does not decrease from current baseline: 96.
- If the finding was false positive, document the evidence instead of editing code.

## High-Risk Files To Review First

- [ ] `frontend/src/screens/ReportScreen.tsx`
- [ ] `frontend/src/screens/WelcomeScreen.tsx`
- [ ] `frontend/src/components/report/AgentRulesPanel.tsx`
- [ ] `frontend/src/components/report/AutoFixPanel.tsx`
- [ ] `frontend/src/components/report/SuppressionManager.tsx`

## Queue/Job Verification

- [ ] For Jobs/Listners that do IO, confirm `ShouldQueue` is used.
- [ ] Confirm retry policy/backoff is defined for changed jobs.
- [ ] Confirm idempotency guard exists before data mutation.
<!-- BPD:AGENT-RULES:END -->
