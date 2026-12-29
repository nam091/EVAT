from __future__ import annotations

from typing import Any, Mapping

DEFAULT_OWNERSHIP_RULES: dict[str, Any] = {
    "infra_sidecar_owner": "Platform-Infra",
    "shared_base_owner": "Platform-BaseImage",
    "sidecar_container_names": ["istio-proxy", "envoy", "fluent-bit", "otel-collector", "vault-agent"],
    "sidecar_images": ["docker.io/istio/proxyv2", "envoyproxy/envoy", "fluent/fluent-bit", "hashicorp/vault"],
    "shared_base_images": ["registry.local/worker-base"],
}


def normalize_ownership_rules(rules: Mapping[str, Any] | None) -> dict[str, Any]:
    merged = dict(DEFAULT_OWNERSHIP_RULES)
    if rules:
        for key, value in rules.items():
            if value is not None:
                merged[key] = value
    return merged
