"""Proof-based completion policy for remediation runs."""

from __future__ import annotations

from datetime import datetime

from .models import FindingDisposition, RemediationRun, TaskState


_APPROVED_DISPOSITIONS = {
    FindingDisposition.FIXED,
    FindingDisposition.CONFIRMED_FALSE_POSITIVE,
    FindingDisposition.INTENTIONAL_DEVIATION,
    FindingDisposition.DEFERRED_WITH_TICKET,
    FindingDisposition.STALE_NOT_REPRODUCED,
}


def completion_checks(run: RemediationRun) -> dict[str, bool]:
    """Return the independent proofs required before a run can complete."""

    selected = {str(value) for value in run.selected_fingerprints if str(value)}
    records = run.dispositions
    dispositions_cover_selection = bool(selected) and selected.issubset(records)
    dispositions_final = dispositions_cover_selection and all(
        records[fingerprint].status in _APPROVED_DISPOSITIONS
        for fingerprint in selected
    )
    disposition_evidence = dispositions_cover_selection and all(
        _disposition_has_evidence(records[fingerprint])
        for fingerprint in selected
    )
    no_blocked_disposition = dispositions_cover_selection and all(
        records[fingerprint].status != FindingDisposition.BLOCKED
        for fingerprint in selected
    )

    task_evidence = bool(run.tasks) and all(bool(task.evidence) for task in run.tasks)
    task_verification = bool(run.tasks) and all(task.verification_passed for task in run.tasks)
    rescan_available = run.rescan_comparison is not None
    no_new_blocking_findings = bool(
        run.rescan_comparison is not None
        and run.rescan_comparison.gate_passed
        and not run.rescan_comparison.blocking_new_fingerprints
    )
    fixed_findings_resolved = _fixed_findings_resolved(run)

    return {
        "dispositions_cover_selection": dispositions_cover_selection,
        "dispositions_final": dispositions_final,
        "disposition_evidence": disposition_evidence,
        "no_blocked_disposition": no_blocked_disposition,
        "task_evidence": task_evidence,
        "task_verification": task_verification,
        "rescan_available": rescan_available,
        "no_new_blocking_findings": no_new_blocking_findings,
        "fixed_findings_resolved": fixed_findings_resolved,
    }


def refresh_completion_state(run: RemediationRun, *, now: datetime) -> RemediationRun:
    """Update task/run state without weakening any completion invariant."""

    data = run.model_copy(deep=True)
    checks = completion_checks(data)
    data.completion_checks = checks
    data.updated_at = now

    selected = {str(value) for value in data.selected_fingerprints if str(value)}
    blocked = any(
        data.dispositions.get(fingerprint) is not None
        and data.dispositions[fingerprint].status == FindingDisposition.BLOCKED
        for fingerprint in selected
    )
    if blocked:
        data.status = "blocked"
        for task in data.tasks:
            if any(
                data.dispositions.get(finding.fingerprint) is not None
                and data.dispositions[finding.fingerprint].status == FindingDisposition.BLOCKED
                for finding in task.findings
            ):
                task.state = TaskState.BLOCKED
                task.updated_at = now
        return data

    if checks and all(checks.values()):
        data.status = "complete"
        for task in data.tasks:
            task.state = TaskState.COMPLETE
            task.updated_at = now
        return data

    if any(result.exit_code is not None for result in data.verification_results):
        data.status = "verifying"
    elif any(task.evidence for task in data.tasks):
        data.status = "active"
    return data


def _disposition_has_evidence(record) -> bool:
    if not str(record.evidence or "").strip():
        return False
    if record.status == FindingDisposition.DEFERRED_WITH_TICKET:
        return bool(str(record.ticket or "").strip())
    return True


def _fixed_findings_resolved(run: RemediationRun) -> bool:
    if run.rescan_comparison is None:
        return False
    resolved = set(run.rescan_comparison.resolved_fingerprints)
    for fingerprint in run.selected_fingerprints:
        record = run.dispositions.get(str(fingerprint))
        if record is None:
            return False
        if record.status in {
            FindingDisposition.FIXED,
            FindingDisposition.STALE_NOT_REPRODUCED,
        } and str(fingerprint) not in resolved:
            return False
    return True


__all__ = ["completion_checks", "refresh_completion_state"]
