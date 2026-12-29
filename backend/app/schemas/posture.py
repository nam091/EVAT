from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class PostureConfidenceOut(BaseModel):
    score: int
    reasons: list[str] = Field(default_factory=list)
    drift_warnings: list[str] = Field(default_factory=list)
    components: dict[str, Any] = Field(default_factory=dict)


class PostureCheckOut(BaseModel):
    id: str
    group: str
    title: str
    status: str
    detail: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    replay_params: dict[str, Any] | None = None


class PostureBlastRadiusOut(BaseModel):
    asset_id: str | None = None
    asset_key: str
    zone: str
    reached_assets: int
    total_assets: int
    percent: float
    crown_jewels_reached: int
    crown_jewel_keys: list[str] = Field(default_factory=list)


class PostureChokePointOut(BaseModel):
    asset_id: str | None = None
    asset_key: str
    path_count: int
    cut_count: int
    recommendation: str


class PostureSummaryOut(BaseModel):
    total_checks: int
    passed: int
    failed: int
    needs_check: int


class PostureCheckResponse(BaseModel):
    generated_at: str | None = None
    confidence: PostureConfidenceOut
    toxic_combinations: list[PostureCheckOut]
    dynamic_playbooks: list[PostureCheckOut]
    blast_radius: list[PostureBlastRadiusOut]
    blast_radius_total: int
    choke_points: list[PostureChokePointOut]
    summary: PostureSummaryOut
