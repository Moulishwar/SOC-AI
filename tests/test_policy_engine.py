"""Policy engine deterministic rules."""

import pytest

from app.policy.policy_engine import FinalAction, apply_policy


def _ai(**kwargs):
    base = {
        "classification": "SSH Brute Force",
        "confidence": 0.9,
        "severity": "high",
        "risk_score": 80,
        "recommended_playbook": "block_ip_and_notify",
        "false_positive_likelihood": 0.1,
        "recommended_actions": ["block_ip"],
        "explanation": "test",
    }
    base.update(kwargs)
    return base


def test_allowlisted_forces_ignore():
    ev = {"source_ip": "1.1.1.1", "allowlisted": True, "previously_blocked": False}
    out = apply_policy(ev, _ai())
    assert out.final_action == FinalAction.IGNORE
    assert out.reason_code == "allowlisted"


def test_previously_blocked_forces_ignore():
    ev = {"source_ip": "1.1.1.1", "allowlisted": False, "previously_blocked": True}
    out = apply_policy(ev, _ai())
    assert out.final_action == FinalAction.IGNORE
    assert out.reason_code == "already_blocked"


def test_llm_block_when_not_guarded():
    ev = {"source_ip": "1.1.1.1", "allowlisted": False, "previously_blocked": False}
    out = apply_policy(ev, _ai(recommended_actions=["block_ip"], recommended_playbook="block_ip_and_notify"))
    assert out.final_action == FinalAction.BLOCK
    assert out.reason_code == "llm_recommend_block"


def test_manual_review_action():
    ev = {"source_ip": "1.1.1.1", "allowlisted": False, "previously_blocked": False}
    out = apply_policy(
        ev,
        _ai(recommended_actions=["manual_review"], recommended_playbook="manual_review"),
    )
    assert out.final_action == FinalAction.MANUAL_REVIEW
    assert out.reason_code == "llm_manual_review"


def test_high_false_positive_ignores():
    ev = {"source_ip": "1.1.1.1", "allowlisted": False, "previously_blocked": False}
    out = apply_policy(ev, _ai(false_positive_likelihood=0.9, recommended_actions=["block_ip"]))
    assert out.final_action == FinalAction.IGNORE
    assert out.reason_code == "high_false_positive_likelihood"


def test_escalate_playbook():
    ev = {"source_ip": "1.1.1.1", "allowlisted": False, "previously_blocked": False}
    out = apply_policy(
        ev,
        _ai(
            recommended_playbook="isolate_host_and_notify",
            recommended_actions=["send_alert"],
            false_positive_likelihood=0.1,
        ),
    )
    assert out.final_action == FinalAction.ESCALATE
