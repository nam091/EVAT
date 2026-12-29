from __future__ import annotations

import base64
from typing import Any

import httpx

from app.ports.issue_tracker import IIssueTracker, IssueDraft, IssueRef, IssueTrackerError, IssueUpdate


class JiraAdapter(IIssueTracker):
    """Jira REST API v2 adapter (works with Jira Data Center and Jira Cloud)."""

    def __init__(
        self,
        *,
        base_url: str,
        email: str,
        api_token: str,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        if not base_url or not email or not api_token:
            raise IssueTrackerError("JiraAdapter requires base_url, email and api_token")
        self._base_url = base_url.rstrip("/")
        self._auth_header = "Basic " + base64.b64encode(f"{email}:{api_token}".encode("utf-8")).decode("ascii")
        self._client = client or httpx.Client(timeout=timeout)

    @property
    def tracker_name(self) -> str:
        return "jira"

    def _headers(self) -> dict[str, str]:
        return {"Authorization": self._auth_header, "Accept": "application/json", "Content-Type": "application/json"}

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            response = self._client.request(method, f"{self._base_url}{path}", headers=self._headers(), **kwargs)
        except httpx.HTTPError as exc:
            raise IssueTrackerError(f"Jira request failed: {exc}") from exc
        if response.status_code >= 400:
            raise IssueTrackerError(f"Jira {method} {path} failed with HTTP {response.status_code}")
        return response

    def _issue_url(self, issue_key: str) -> str:
        return f"{self._base_url}/browse/{issue_key}"

    def create_issue(self, draft: IssueDraft) -> IssueRef:
        payload = {
            "fields": {
                "project": {"key": draft.project_key},
                "summary": draft.summary,
                "description": draft.description,
                "issuetype": {"name": "Task"},
                "labels": list(draft.labels),
            }
        }
        data = self._request("POST", "/rest/api/2/issue", json=payload).json()
        issue_key = data.get("key")
        if not issue_key:
            raise IssueTrackerError("Jira create_issue returned no issue key")
        return IssueRef(issue_key=issue_key, status="OPEN", url=self._issue_url(issue_key))

    def update_issue(self, issue_key: str, update: IssueUpdate) -> IssueRef:
        if update.status:
            transitions = self._request("GET", f"/rest/api/2/issue/{issue_key}/transitions").json().get("transitions") or []
            target = update.status.strip().lower()
            match = next(
                (
                    t
                    for t in transitions
                    if str((t.get("to") or {}).get("name", "")).lower() == target or str(t.get("name", "")).lower() == target
                ),
                None,
            )
            if match is None:
                raise IssueTrackerError(f"No Jira transition to status '{update.status}' for {issue_key}")
            self._request("POST", f"/rest/api/2/issue/{issue_key}/transitions", json={"transition": {"id": match["id"]}})
        if update.comment:
            self._request("POST", f"/rest/api/2/issue/{issue_key}/comment", json={"body": update.comment})
        return self.get_issue(issue_key)

    def get_issue(self, issue_key: str) -> IssueRef:
        data = self._request("GET", f"/rest/api/2/issue/{issue_key}?fields=status,summary").json()
        status = ((data.get("fields") or {}).get("status") or {}).get("name") or "UNKNOWN"
        return IssueRef(issue_key=issue_key, status=status, url=self._issue_url(issue_key))

    def health(self) -> dict:
        try:
            response = self._client.get(f"{self._base_url}/rest/api/2/myself", headers=self._headers())
            status = "ok" if response.status_code == 200 else "degraded"
        except httpx.HTTPError:
            status = "unreachable"
        return {"tracker": self.tracker_name, "status": status}
