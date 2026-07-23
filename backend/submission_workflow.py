from __future__ import annotations

from dataclasses import dataclass


class WorkflowStateError(RuntimeError):
    pass


@dataclass(frozen=True)
class SubmissionTransition:
    action: str
    allowed_from: frozenset[str]
    target: str
    conflict_message: str


TRANSITIONS = {
    "approve": SubmissionTransition(
        "approve",
        frozenset({"pending_review"}),
        "approved",
        "该提交已被其他审核员处理",
    ),
    "reject": SubmissionTransition(
        "reject",
        frozenset({"pending_review"}),
        "rejected",
        "该提交已被其他审核员处理",
    ),
    "request_changes": SubmissionTransition(
        "request_changes",
        frozenset({"pending_review"}),
        "changes_requested",
        "该提交已被其他审核员处理",
    ),
    "resubmit": SubmissionTransition(
        "resubmit",
        frozenset({"draft", "changes_requested"}),
        "pending_review",
        "当前状态不能重新提交",
    ),
    "withdraw": SubmissionTransition(
        "withdraw",
        frozenset({"pending_review"}),
        "withdrawn",
        "只有待审核提交可以撤回",
    ),
    "unpublish": SubmissionTransition(
        "unpublish",
        frozenset({"approved"}),
        "unpublished",
        "只有已发布 Skill 可以下架",
    ),
    "restore": SubmissionTransition(
        "restore",
        frozenset({"unpublished"}),
        "approved",
        "只有已下架 Skill 可以恢复",
    ),
}


def require_transition(action: str, current_status: str) -> SubmissionTransition:
    try:
        transition = TRANSITIONS[action]
    except KeyError as exc:
        raise ValueError(f"未知提交状态动作：{action}") from exc
    if current_status not in transition.allowed_from:
        raise WorkflowStateError(transition.conflict_message)
    return transition


__all__ = [
    "SubmissionTransition",
    "TRANSITIONS",
    "WorkflowStateError",
    "require_transition",
]
