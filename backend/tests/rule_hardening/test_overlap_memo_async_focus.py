"""Phase 02 — overlap proof: memoization/hooks (I), async handlers (S),
accessibility focus (T). No detector changes here."""

from __future__ import annotations

from core.rule_registry import REGISTERED_RULES
from core.ruleset import RuleConfig
from schemas.facts import Facts

CFG = RuleConfig()


def _facts(**kwargs) -> Facts:
    return Facts(project_path=".", **kwargs)


def _run(rule_id: str, filename: str, content: str, **fact_kwargs):
    rule = REGISTERED_RULES[rule_id](None)
    facts = _facts(**fact_kwargs)
    for hook in ("analyze_regex", "analyze_ast", "analyze"):
        fn = getattr(rule, hook, None)
        if fn is None:
            continue
        try:
            found = fn(filename, content, facts, None) if hook != "analyze" else fn(facts, None)
        except TypeError:
            continue
        if found:
            return found
    return []


INLINE_IN_MEMO = """
import { memo } from 'react';
const AppointmentCard = memo(function AppointmentCard({ onSelect }) {
    return <button onClick={onSelect}>Open</button>;
});
function AppointmentList({ items, onSelect }) {
    return (
        <div>
            {items.map((item) => (
                <AppointmentCard key={item.id} onSelect={() => onSelect(item.id)} />
            ))}
        </div>
    );
}
"""

FIX_APPLIED = """
import { memo, useCallback } from 'react';
const AppointmentCard = memo(function AppointmentCard({ onSelect }) {
    return <button onClick={onSelect}>Open</button>;
});
function AppointmentList({ items, onSelect }) {
    const handleSelect = useCallback((id) => onSelect(id), [onSelect]);
    return (
        <div>
            {items.map((item) => (
                <AppointmentCard key={item.id} onSelect={() => handleSelect(item.id)} />
            ))}
        </div>
    );
}
"""

TRIVIAL_CALLBACK = """import { useCallback } from 'react';
export const B = ({onSave}) => {
  const h = useCallback(() => { onSave(); }, [onSave]);
  return <button onClick={h}>s</button>;
};
"""

EXPENSIVE_NO_MEMO = """export const L = ({items}) => {
  const rows = items.filter(i => i.ok).map(i => heavy(i));
  return <ul>{rows}</ul>;
};
"""

TRIVIAL_MEMO = """import { useMemo } from 'react';
export const L = ({items}) => {
  const n = useMemo(() => items.length, [items]);
  return <div>{n}</div>;
};
"""

EFFECT_NO_DEPS = """import { useEffect } from 'react';
export const L = ({id}) => {
  useEffect(() => { load(id); });
  return <div/>;
};
"""


def test_missing_usecallback_fires_on_inline_handler_in_memo_list():
    out = _run("missing-usecallback-for-event-handlers", "src/List.tsx", INLINE_IN_MEMO)
    assert len(out) == 1 and out[0].severity.value == "medium"


def test_recommended_usecallback_fix_triggers_overuse_and_still_missing():
    # Phase 06 reconciliation: the parameterized forwarder the missing rule
    # recommends is exempt from overuse; the remaining inline arrow still
    # fires missing — one coherent verdict per scope element.
    missing = _run("missing-usecallback-for-event-handlers", "src/List.tsx", FIX_APPLIED)
    overuse = _run("usecallback-overuse", "src/List.tsx", FIX_APPLIED)
    assert len(missing) == 1, "missing rule still fires after the recommended fix"
    assert overuse == [], "overuse must exempt the recommended parameterized forwarder"


def test_overuse_fires_on_trivial_callback():
    out = _run("usecallback-overuse", "src/B.tsx", TRIVIAL_CALLBACK)
    assert len(out) == 1 and out[0].severity.value == "low"


def test_missing_usememo_fires_on_expensive_calc():
    out = _run("missing-usememo-for-expensive-calc", "src/L.tsx", EXPENSIVE_NO_MEMO)
    assert len(out) == 1 and out[0].severity.value == "medium"


def test_usememo_overuse_fires_on_trivial_memo():
    out = _run("usememo-overuse", "src/L.tsx", TRIVIAL_MEMO)
    assert len(out) == 1 and out[0].severity.value == "low"


def test_effect_without_deps_fires_react_useeffect_deps():
    out = _run("react-useeffect-deps", "src/L.tsx", EFFECT_NO_DEPS)
    assert len(out) == 1


# --- S: async handlers -------------------------------------------------------

UNGUARDED = """function SaveForm() {
  const handleSave = async () => {
    await api.post('/save');
  };
  return <button onClick={handleSave}>Save</button>;
}
"""

GUARDED = """function SaveForm() {
  const [processing, setProcessing] = useState(false);
  const handleSave = async () => {
    if (processing) return;
    setProcessing(true);
    try {
      await api.post('/save');
    } finally {
      setProcessing(false);
    }
  };
  return <button onClick={handleSave} disabled={processing}>Save</button>;
}
"""

FORM_NO_GUARD = """export const F = () => {
  const submit = async (e) => { e.preventDefault(); await api.post('/f', data); };
  return <form onSubmit={submit}><button type='submit'>go</button></form>;
};
"""


def test_unguarded_handler_fires_both_promise_rules():
    # Same handler, same root cause, two findings (HIGH + MEDIUM): duplicate.
    a = _run("unhandled-promise-in-handler", "resources/js/pages/SaveForm.tsx", UNGUARDED)
    b = _run("unsafe-async-handler-without-guard", "resources/js/pages/SaveForm.tsx", UNGUARDED)
    assert len(a) == 1 and a[0].severity.value == "high"
    assert len(b) == 1 and b[0].severity.value == "medium"


def test_guarded_handler_silences_both_promise_rules():
    assert _run("unhandled-promise-in-handler", "resources/js/pages/SaveForm.tsx", GUARDED) == []
    assert _run("unsafe-async-handler-without-guard", "resources/js/pages/SaveForm.tsx", GUARDED) == []


def test_double_submit_is_a_distinct_submit_guard_concern():
    out = _run("form-double-submit", "src/F.tsx", FORM_NO_GUARD)
    assert len(out) == 1 and out[0].severity.value == "high"


# --- T: focus ----------------------------------------------------------------

OUTLINE_NONE_CSS = ".btn:focus { outline: none; }\n"
OUTLINE_REPLACED_CSS = ".btn:focus { outline: none; box-shadow: 0 0 0 2px blue; }\n"
TAILWIND_OUTLINE_NONE = """export function ActionButton() {
  return <button className="focus:outline-none">Save</button>;
}
"""
TAILWIND_RING = """export function ActionButton() {
  return <button className="focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500">Save</button>;
}
"""
DIALOG_NO_RESTORE = """export function DeleteModal() {
  return (
    <DialogContent role="dialog" onOpenChange={setOpen}>
      Confirm
    </DialogContent>
  );
}
"""
DIALOG_RESTORE = """export function DeleteModal() {
  return (
    <DialogContent role="dialog" onOpenChange={setOpen} onCloseAutoFocus={restoreFocus}>
      Confirm
    </DialogContent>
  );
}
"""
MODAL_NO_TRAP = "export const M = ({open}) => open ? <div role='dialog'><p>hi</p></div> : null;\n"


def test_css_outline_removal_vs_replacement():
    assert len(_run("css-focus-outline-without-replacement", "src/a.css", OUTLINE_NONE_CSS)) == 1
    assert _run("css-focus-outline-without-replacement", "src/a.css", OUTLINE_REPLACED_CSS) == []


def test_tailwind_outline_none_fires_focus_indicator_but_ring_silences():
    assert len(_run("focus-indicator-missing", "resources/js/components/buttons/ActionButton.tsx", TAILWIND_OUTLINE_NONE)) == 1
    assert _run("focus-indicator-missing", "resources/js/components/buttons/ActionButton.tsx", TAILWIND_RING) == []


def test_dialog_without_restore_fires_but_restore_silences():
    assert (
        len(_run("dialog-focus-restore-missing", "resources/js/components/modals/DeleteModal.tsx", DIALOG_NO_RESTORE))
        == 1
    )
    assert (
        _run("dialog-focus-restore-missing", "resources/js/components/modals/DeleteModal.tsx", DIALOG_RESTORE)
        == []
    )


def test_modal_without_trap_fires():
    assert len(_run("modal-trap-focus", "src/M.tsx", MODAL_NO_TRAP)) == 1
