"""Port: issue tracker integration (Jira now, GitLab Issues later)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


class IssueTrackerError(Exception):
    pass


@dataclass(frozen=True)
class IssueDraft:
    fingerprint: str
    tag: str
    summary: str
    description: str
    owner_team: str
    severity: str
    project_key: str
    labels: tuple[str, ...] = ()


@dataclass(frozen=True)
class IssueUpdate:
    status: str | None = None
    comment: str | None = None


@dataclass(frozen=True)
class IssueRef:
    issue_key: str
    status: str
    url: str | None = None


class IIssueTracker(ABC):
    @property
    @abstractmethod
    def tracker_name(self) -> str: ...

    @abstractmethod
    def create_issue(self, draft: IssueDraft) -> IssueRef: ...

    @abstractmethod
    def update_issue(self, issue_key: str, update: IssueUpdate) -> IssueRef: ...

    @abstractmethod
    def get_issue(self, issue_key: str) -> IssueRef: ...

    @abstractmethod
    def health(self) -> dict: ...
