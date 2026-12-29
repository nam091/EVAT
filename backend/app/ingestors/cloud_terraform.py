from __future__ import annotations

import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from typing import Any, Iterable

MAX_CLOUD_UPLOAD_BYTES = 100 * 1024 * 1024
MAX_CLOUD_UNCOMPRESSED_BYTES = 200 * 1024 * 1024
MAX_CLOUD_JSON_BYTES = 100 * 1024 * 1024
MAX_CLOUD_ZIP_ENTRIES = 1000
MAX_CLOUD_RESOURCES = 250_000

CLOUD_PROVIDERS = ("AWS", "AZURE", "GCP", "OTHER")
CLOUD_CATEGORIES = (
    "INTERNET",
    "COMPUTE",
    "STORAGE",
    "DATABASE",
    "NETWORK",
    "SECURITY",
    "IAM",
    "LOGGING",
    "CONTAINER",
    "SERVERLESS",
    "SECRET",
    "KEY",
    "OTHER",
)
CLOUD_EDGE_TYPES = (
    "EXPOSES",
    "REFERENCES",
    "ALLOWS_INGRESS",
    "ATTACHED_TO",
    "CONTAINS",
    "ASSUMES",
    "MEMBER_OF",
    "TRUSTS",
    "USES_KEY",
    "USES_SECRET",
    "LOGS_TO",
    "ENCRYPTS_WITH",
    "PROTECTS",
    "ROUTES_TO",
)
CROWN_JEWEL_CATEGORIES = frozenset({"DATABASE", "STORAGE", "SECRET", "KEY"})
PUBLIC_ACL_VALUES = frozenset(
    {
        "public-read",
        "public-read-write",
        "authenticated-read",
        "allusers",
        "allauthenticatedusers",
        "public",
    }
)
OPEN_CIDRS = frozenset({"0.0.0.0/0", "::/0", "*"})
SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|access_key|secret_key|private_key|api_key|token|credential|"
    r"connection_string|master_password|administrator_login_password|storage_account_access_key|"
    r"client_secret|auth_token|key_value|encryption_key)$",
    re.I,
)
SECRET_VALUE_RE = re.compile(
    r"(?i)(aws_secret_access_key|aws_access_key_id|db_password|password\s*=|secret_key|"
    r"private_key|api_key|token\s*=|bearer\s+[a-z0-9._-]{8,}|begin\s+(?:rsa\s+)?private\s+key)"
)
REFERENCE_RE = re.compile(r"\$\{([^{}]+)\}")
REFERENCE_BASE_RE = re.compile(r"^([a-z][a-z0-9_]*\.[A-Za-z0-9_-]+)")

CATEGORY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "DATABASE",
        (
            "db_instance",
            "rds_cluster",
            "dynamodb_table",
            "neptune_cluster",
            "elasticsearch_domain",
            "sql_server",
            "mssql_server",
            "mysql_server",
            "postgresql_server",
            "sql_database",
            "bigquery_dataset",
            "bigquery_table",
            "cosmosdb",
            "redis",
            "memorystore",
            "spanner",
            "database",
        ),
    ),
    (
        "STORAGE",
        (
            "s3_bucket",
            "storage_account",
            "storage_bucket",
            "storage_container",
            "gcs_bucket",
            "ebs_volume",
            "ebs_snapshot",
            "managed_disk",
            "compute_disk",
            "efs_file_system",
            "fsx",
            "blob",
            "bucket",
            "disk",
        ),
    ),
    (
        "SECRET",
        (
            "key_vault_secret",
            "secretsmanager_secret",
            "ssm_parameter",
            "secret",
        ),
    ),
    (
        "KEY",
        (
            "kms_key",
            "kms_alias",
            "key_vault",
            "key_vault_key",
            "kms_crypto_key",
            "crypto_key",
        ),
    ),
    (
        "LOGGING",
        (
            "flow_log",
            "cloudtrail",
            "trail",
            "log_profile",
            "monitor_log_profile",
            "log_group",
            "log_sink",
            "logging",
            "audit",
        ),
    ),
    (
        "IAM",
        (
            "iam_role",
            "iam_user",
            "iam_group",
            "iam_policy",
            "iam_access_key",
            "iam_user_policy",
            "iam_role_policy",
            "iam_role_policy_attachment",
            "iam_user_policy_attachment",
            "iam_group_policy_attachment",
            "iam_instance_profile",
            "role_definition",
            "role_assignment",
            "policy_definition",
            "policy_assignment",
            "service_account",
            "iam_binding",
            "iam_member",
            "iam_policy_attachment",
            "domain_policy",
        ),
    ),
    (
        "SECURITY",
        (
            "security_group",
            "network_security_group",
            "security_center",
            "guardduty",
            "waf",
            "acm_certificate",
            "certificate",
            "firewall",
        ),
    ),
    (
        "NETWORK",
        (
            "vpc",
            "virtual_network",
            "subnet",
            "network",
            "route",
            "route_table",
            "internet_gateway",
            "nat_gateway",
            "load_balancer",
            "elb",
            "alb",
            "application_gateway",
            "network_interface",
            "network_watcher",
            "network_watcher_flow_log",
            "dns",
            "private_endpoint",
            "public_ip",
        ),
    ),
    (
        "CONTAINER",
        (
            "eks_cluster",
            "kubernetes_cluster",
            "container_cluster",
            "container_node_pool",
            "ecr_repository",
            "ecs_cluster",
            "ecs_service",
            "gke",
            "artifact_registry",
        ),
    ),
    (
        "SERVERLESS",
        (
            "lambda_function",
            "function_app",
            "cloud_function",
        ),
    ),
    (
        "COMPUTE",
        (
            "instance",
            "virtual_machine",
            "linux_virtual_machine",
            "windows_virtual_machine",
            "app_service",
            "launch_template",
            "autoscaling_group",
            "batch_compute_environment",
        ),
    ),
)

COMPANION_RULES: dict[str, tuple[str, tuple[str, ...], str]] = {
    "aws_s3_bucket_public_access_block": ("aws_s3_bucket", ("bucket",), "public_access_block"),
    "aws_s3_bucket_server_side_encryption_configuration": (
        "aws_s3_bucket",
        ("bucket",),
        "server_side_encryption_configuration",
    ),
    "aws_s3_bucket_versioning": ("aws_s3_bucket", ("bucket",), "versioning"),
    "aws_s3_bucket_logging": ("aws_s3_bucket", ("bucket",), "logging"),
    "aws_s3_bucket_acl": ("aws_s3_bucket", ("bucket",), "bucket_acl"),
    "aws_s3_bucket_policy": ("aws_s3_bucket", ("bucket",), "policy"),
    "aws_security_group_rule": ("aws_security_group", ("security_group_id",), "__security_group_rule__"),
    "aws_iam_role_policy_attachment": ("aws_iam_role", ("role",), "policy_attachments"),
    "aws_iam_role_policy": ("aws_iam_role", ("role",), "inline_policies"),
    "aws_iam_user_policy": ("aws_iam_user", ("user",), "inline_policies"),
    "aws_iam_user_policy_attachment": ("aws_iam_user", ("user",), "policy_attachments"),
    "aws_iam_group_policy_attachment": ("aws_iam_group", ("group",), "policy_attachments"),
    "aws_iam_group_policy": ("aws_iam_group", ("group",), "inline_policies"),
    "azurerm_mssql_server_security_alert_policy": (
        ("azurerm_mssql_server", "azurerm_sql_server"),
        ("server_id", "server_name"),
        "security_alert_policy",
    ),
    "aws_elasticsearch_domain_policy": (
        "aws_elasticsearch_domain",
        ("domain_name",),
        "access_policies",
    ),
    "azurerm_storage_account_network_rules": (
        "azurerm_storage_account",
        ("storage_account_id", "storage_account_name"),
        "network_rules",
    ),
    "azurerm_key_vault_key": ("azurerm_key_vault", ("key_vault_id",), "keys"),
    "azurerm_key_vault_secret": ("azurerm_key_vault", ("key_vault_id",), "secrets"),
    "google_storage_bucket_iam_binding": ("google_storage_bucket", ("bucket",), "iam_bindings"),
    "google_storage_bucket_iam_member": ("google_storage_bucket", ("bucket",), "iam_bindings"),
    "aws_route_table_association": ("aws_route_table", ("route_table_id",), "associations"),
    "aws_volume_attachment": ("aws_instance", ("instance_id",), "volume_attachments"),
}


class CloudIngestError(ValueError):
    """Raised for malformed, empty, oversized or unsafe Terraform input (mapped to HTTP 422)."""


@dataclass(frozen=True)
class ParsedCloudResource:
    address: str
    provider: str
    resource_type: str
    name: str
    category: str
    is_public: bool
    is_crown_jewel: bool
    properties: dict[str, Any]


@dataclass(frozen=True)
class ParsedCloudRelation:
    source_address: str
    target_address: str
    edge_type: str
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedCloudGraph:
    resources: list[ParsedCloudResource] = field(default_factory=list)
    relations: list[ParsedCloudRelation] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    records: int = 0
    skipped_relations: int = 0
    merged_companions: int = 0
    secret_fields: int = 0


def _as_str(value: Any, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float, bool)):
        return str(value).strip()
    return default


def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes", "y", "enabled", "on"}
    return default


def _iter_dicts(value: Any) -> Iterable[dict[str, Any]]:
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _iter_dicts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_dicts(item)


def _iter_strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_strings(item)


def _is_open_cidr(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip() in OPEN_CIDRS
    if isinstance(value, list):
        return any(_is_open_cidr(item) for item in value)
    return False


def _port_range(value: Any) -> tuple[int, int] | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value), int(value)
    text = str(value).strip()
    if not text or text == "*":
        return 0, 65535
    if text == "-1":
        return 0, 65535
    if "-" in text:
        left, right = text.split("-", 1)
        try:
            return int(left), int(right)
        except ValueError:
            return None
    try:
        port = int(text)
        return port, port
    except ValueError:
        return None


def open_ingress_rules(values: dict[str, Any]) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for container in _iter_dicts(values):
        for key in ("ingress", "security_rule", "allow", "ingress_rules"):
            raw = container.get(key)
            if raw is None:
                continue
            items = raw if isinstance(raw, list) else [raw]
            for item in items:
                if not isinstance(item, dict):
                    continue
                if key == "security_rule" and str(item.get("direction") or "").lower() not in {"inbound", "ingress", ""}:
                    continue
                if key == "security_rule" and str(item.get("access") or "").lower() == "deny":
                    continue
                cidr_values: list[Any] = []
                for cidr_key in (
                    "cidr_blocks",
                    "ipv4_cidr_blocks",
                    "ipv6_cidr_blocks",
                    "source_ranges",
                    "source_address_prefix",
                    "source_address_prefixes",
                    "cidr_block",
                ):
                    if cidr_key in item:
                        cidr_values.append(item[cidr_key])
                if not cidr_values or not any(_is_open_cidr(value) for value in cidr_values):
                    continue
                ports: list[tuple[int, int]] = []
                for port_key in ("from_port", "to_port", "destination_port_range", "port", "ports"):
                    if port_key in item:
                        raw_port = item[port_key]
                        if isinstance(raw_port, list):
                            for entry in raw_port:
                                parsed = _port_range(entry)
                                if parsed:
                                    ports.append(parsed)
                        else:
                            parsed = _port_range(raw_port)
                            if parsed:
                                ports.append(parsed)
                if not ports:
                    ports = [(0, 65535)]
                rules.append({"ports": ports, "cidrs": [str(value) for value in cidr_values]})
    for container in _iter_dicts(values):
        for key in ("authorized_networks", "master_authorized_networks_config"):
            raw = container.get(key)
            if raw is None:
                continue
            items = raw if isinstance(raw, list) else [raw]
            for item in items:
                if not isinstance(item, dict):
                    continue
                cidr = item.get("value") or item.get("cidr_block")
                if _is_open_cidr(cidr):
                    rules.append({"ports": [(0, 65535)], "cidrs": [str(cidr)]})
    return rules


PUBLIC_ACCESS_BLOCK_KEYS = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)


def _public_access_block_fully_blocks(values: dict[str, Any]) -> bool:
    for container in _iter_dicts(values):
        if any(key in container for key in PUBLIC_ACCESS_BLOCK_KEYS):
            if all(_as_bool(container.get(key)) for key in PUBLIC_ACCESS_BLOCK_KEYS):
                return True
    return False


def _acl_value_is_public(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in PUBLIC_ACL_VALUES
    if isinstance(value, dict):
        nested = value.get("acl")
        if isinstance(nested, str) and nested.strip().lower() in PUBLIC_ACL_VALUES:
            return True
        for grant in _iter_dicts(value):
            grantee = grant.get("grantee") if isinstance(grant.get("grantee"), dict) else {}
            uri = _as_str(grantee.get("uri") or grant.get("uri")).lower()
            if "allusers" in uri or "authenticatedusers" in uri:
                return True
    return False


def _has_public_acl(values: dict[str, Any]) -> bool:
    if _public_access_block_fully_blocks(values):
        return False
    for container in _iter_dicts(values):
        for key in ("acl", "bucket_acl", "access_control_policy"):
            if key in container and _acl_value_is_public(container.get(key)):
                return True
    return False


def _parse_policy_value(value: Any) -> Any:
    if isinstance(value, str):
        text = value.strip()
        if text.startswith(("{", "[")):
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                return None
    return value


def _iter_policy_statements(value: Any) -> Iterable[dict[str, Any]]:
    parsed = _parse_policy_value(value)
    if isinstance(parsed, list):
        for item in parsed:
            yield from _iter_policy_statements(item)
        return
    if not isinstance(parsed, dict):
        return
    for key in ("Statement", "statement", "Statements", "statements"):
        raw = parsed.get(key)
        if raw is None:
            continue
        items = raw if isinstance(raw, list) else [raw]
        for item in items:
            parsed_item = _parse_policy_value(item)
            if isinstance(parsed_item, dict):
                yield parsed_item
    for key, item in parsed.items():
        if key in {"Statement", "statement", "Statements", "statements"}:
            continue
        if isinstance(item, (dict, list, str)):
            yield from _iter_policy_statements(item)


def _principal_is_wildcard(principal: Any) -> bool:
    if isinstance(principal, str):
        return principal.strip() == "*"
    if isinstance(principal, list):
        return any(_principal_is_wildcard(item) for item in principal)
    if isinstance(principal, dict):
        for key, value in principal.items():
            if str(key).strip() == "*":
                return True
            if _principal_is_wildcard(value):
                return True
    return False


def _policy_allows_public_principal(value: Any) -> bool:
    for statement in _iter_policy_statements(value):
        effect = _as_str(statement.get("Effect") or statement.get("effect"), "Allow").lower()
        if effect != "allow":
            continue
        principal = statement.get("Principal")
        if principal is None:
            principal = statement.get("principal")
        if _principal_is_wildcard(principal):
            return True
    return False


def _has_public_bucket_policy(values: dict[str, Any]) -> bool:
    if _public_access_block_fully_blocks(values):
        return False
    for container in _iter_dicts(values):
        for key in ("policy", "bucket_policy"):
            raw = container.get(key)
            if raw is not None and _policy_allows_public_principal(raw):
                return True
    return False


def _has_public_principal(values: dict[str, Any]) -> bool:
    for container in _iter_dicts(values):
        for key in ("members", "identifiers", "principals"):
            raw = container.get(key)
            if isinstance(raw, str):
                raw = [raw]
            if isinstance(raw, list):
                for item in raw:
                    text = _as_str(item).lower()
                    if text in {"*", "allusers", "allauthenticatedusers"}:
                        return True
        special = _as_str(container.get("special_group")).lower()
        if special in {"allusers", "allauthenticatedusers"}:
            return True
    for text in _iter_strings(values):
        lowered = text.lower()
        if "allusers" in lowered or "allauthenticatedusers" in lowered:
            return True
        if re.search(r'"principal"\s*:\s*(\{[^}]*\*|"\*")', lowered):
            return True
    return False


def _has_public_network_interface(values: dict[str, Any]) -> bool:
    for container in _iter_dicts(values):
        if "access_config" in container:
            return True
        if _as_bool(container.get("associate_public_ip_address")):
            return True
    return False


def _is_public_resource(resource_type: str, category: str, values: dict[str, Any]) -> bool:
    for container in _iter_dicts(values):
        if _as_bool(container.get("publicly_accessible")):
            return True
        if _as_bool(container.get("public_network_access_enabled")):
            return True
        if _as_bool(container.get("map_public_ip_on_launch")):
            return True
        if _as_bool(container.get("associate_public_ip_address")):
            return True
        if _as_bool(container.get("public_access")) or _as_bool(container.get("public")):
            return True
    pab_blocked = _public_access_block_fully_blocks(values)
    if (
        _has_public_acl(values)
        or _has_public_bucket_policy(values)
        or (not pab_blocked and _has_public_principal(values))
        or _has_public_network_interface(values)
    ):
        return True
    if open_ingress_rules(values):
        return True
    return False


def _values_have_wildcard_policy(values: dict[str, Any]) -> bool:
    actions: list[str] = []
    resources: list[str] = []

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key in ("action", "actions", "Action", "Actions"):
                raw = value.get(key)
                if isinstance(raw, str):
                    actions.append(raw)
                elif isinstance(raw, list):
                    actions.extend(str(item) for item in raw if isinstance(item, (str, int, float)))
            for key in ("resource", "resources", "Resource", "Resources"):
                raw = value.get(key)
                if isinstance(raw, str):
                    resources.append(raw)
                elif isinstance(raw, list):
                    resources.extend(str(item) for item in raw if isinstance(item, (str, int, float)))
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str):
            text = value.strip()
            if text.startswith(("{", "[")):
                try:
                    walk(json.loads(text))
                except json.JSONDecodeError:
                    pass

    walk(values)
    action_wildcard = any("*" in action for action in actions)
    resource_wildcard = any("*" in item for item in resources) if resources else True
    return action_wildcard and resource_wildcard


def _is_crown_jewel(category: str, values: dict[str, Any]) -> bool:
    if category in CROWN_JEWEL_CATEGORIES:
        return True
    if category == "IAM" and _values_have_wildcard_policy(values):
        return True
    for container in _iter_dicts(values):
        if _as_bool(container.get("is_crown_jewel")):
            return True
    return False


def _classify_category(resource_type: str) -> str:
    lowered = resource_type.lower()
    if lowered == "internet":
        return "INTERNET"
    for category, tokens in CATEGORY_RULES:
        if any(token in lowered for token in tokens):
            return category
    return "OTHER"


def _provider_for_type(resource_type: str) -> str:
    if resource_type.startswith("aws_"):
        return "AWS"
    if resource_type.startswith(("azurerm_", "azuread_")):
        return "AZURE"
    if resource_type.startswith("google_"):
        return "GCP"
    return "OTHER"


def _display_name(resource_type: str, resource_name: str, values: dict[str, Any]) -> str:
    for key in (
        "name",
        "bucket",
        "bucket_name",
        "function_name",
        "identifier",
        "display_name",
        "cluster_name",
        "repository_name",
        "key_vault_name",
        "account_name",
        "server_name",
        "database_name",
        "instance_name",
        "network_name",
        "subnet_name",
        "firewall_name",
        "domain_name",
        "resource_group_name",
        "dataset_id",
        "app_service_plan_id",
    ):
        value = values.get(key)
        if isinstance(value, str) and value.strip() and "${" not in value:
            return value.strip()[:256]
    return resource_name[:256]


def _sanitize_value(
    value: Any,
    *,
    resource_type: str,
    path: str,
    secret_fields: list[str],
) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            child_path = f"{path}.{key_text}" if path else key_text
            if SECRET_KEY_RE.search(key_text) or (
                key_text.lower() == "value" and ("secret" in resource_type.lower() or "key_vault" in resource_type.lower())
            ):
                secret_fields.append(child_path)
                out[key_text] = "[REDACTED]"
                continue
            out[key_text] = _sanitize_value(
                item,
                resource_type=resource_type,
                path=child_path,
                secret_fields=secret_fields,
            )
        return out
    if isinstance(value, list):
        return [
            _sanitize_value(item, resource_type=resource_type, path=f"{path}[{index}]", secret_fields=secret_fields)
            for index, item in enumerate(value)
        ]
    if isinstance(value, str) and SECRET_VALUE_RE.search(value):
        secret_fields.append(path or "value")
        return "[REDACTED]"
    return value


def _extract_references(value: Any) -> list[str]:
    refs: set[str] = set()
    if isinstance(value, str):
        for match in REFERENCE_RE.finditer(value):
            expr = match.group(1).strip()
            if expr.startswith(("local.", "var.", "path.", "data.", "module.", "count.")):
                continue
            base_match = REFERENCE_BASE_RE.match(expr)
            if base_match:
                refs.add(base_match.group(1))
    elif isinstance(value, list):
        for item in value:
            refs.update(_extract_references(item))
    elif isinstance(value, dict):
        for item in value.values():
            refs.update(_extract_references(item))
    return sorted(refs)


def _config_references(configuration: dict[str, Any]) -> list[str]:
    refs: set[str] = set()
    for container in _iter_dicts(configuration):
        raw = container.get("references")
        if isinstance(raw, list):
            for item in raw:
                text = _as_str(item)
                if not text or text.startswith(("local.", "var.", "path.", "data.", "module.", "count.")):
                    continue
                base_match = REFERENCE_BASE_RE.match(text)
                if base_match:
                    refs.add(base_match.group(1))
    return sorted(refs)


def _collect_module_resources(module: Any, *, mode: str) -> list[dict[str, Any]]:
    if not isinstance(module, dict):
        return []
    out: list[dict[str, Any]] = []
    resources = module.get("resources")
    if isinstance(resources, list):
        for item in resources:
            if isinstance(item, dict):
                out.append(item)
    child_modules = module.get("child_modules")
    if isinstance(child_modules, list):
        for child in child_modules:
            out.extend(_collect_module_resources(child, mode=mode))
    return out


def _parse_json_document(payload: Any, filename: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(payload, dict):
        raise CloudIngestError(f"{filename}: Terraform JSON must be an object")
    format_version = payload.get("format_version")
    if not isinstance(format_version, str) or not format_version.strip():
        raise CloudIngestError(f"{filename}: missing format_version")
    planned_resources: list[dict[str, Any]] = []
    state_resources: list[dict[str, Any]] = []
    configuration_resources: dict[str, dict[str, Any]] = {}
    planned_values = payload.get("planned_values")
    if isinstance(planned_values, dict):
        planned_resources = _collect_module_resources(planned_values.get("root_module"), mode="plan")
    values = payload.get("values")
    if isinstance(values, dict):
        state_resources = _collect_module_resources(values.get("root_module"), mode="state")
    configuration = payload.get("configuration")
    if isinstance(configuration, dict):
        for item in _collect_module_resources(configuration.get("root_module"), mode="config"):
            address = _as_str(item.get("address"))
            if address:
                configuration_resources[address] = item
    if not planned_resources and not state_resources:
        raise CloudIngestError(f"{filename}: no planned_values or values resources found")
    combined: list[dict[str, Any]] = []
    for item in planned_resources or state_resources:
        address = _as_str(item.get("address"))
        if not address:
            continue
        merged = dict(item)
        if address in configuration_resources:
            merged["_configuration"] = configuration_resources[address]
        combined.append(merged)
    return combined, list(configuration_resources.values())


def _parse_zip_bytes(filename: str, data: bytes) -> list[tuple[str, bytes]]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise CloudIngestError(f"{filename}: invalid ZIP archive") from exc
    files: list[tuple[str, bytes]] = []
    total_uncompressed = 0
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_CLOUD_ZIP_ENTRIES:
            raise CloudIngestError(f"{filename}: ZIP contains too many entries")
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/"):
                raise CloudIngestError(f"{filename}: ZIP entry path traversal is not allowed")
            if info.flag_bits & 0x1:
                raise CloudIngestError(f"{filename}: encrypted ZIP entries are not supported")
            if not name.lower().endswith(".json"):
                continue
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_CLOUD_UNCOMPRESSED_BYTES:
                raise CloudIngestError(f"{filename}: ZIP uncompressed size exceeds the limit")
            if info.file_size > MAX_CLOUD_JSON_BYTES:
                raise CloudIngestError(f"{filename}: ZIP entry {name} exceeds the JSON size limit")
            try:
                content = archive.read(info)
            except (RuntimeError, zipfile.BadZipFile) as exc:
                raise CloudIngestError(f"{filename}: cannot read ZIP entry {name}") from exc
            if len(content) > MAX_CLOUD_JSON_BYTES:
                raise CloudIngestError(f"{filename}: ZIP entry {name} exceeds the JSON size limit")
            files.append((name, content))
    if not files:
        raise CloudIngestError(f"{filename}: ZIP contains no JSON files")
    return files


def _parse_json_bytes(filename: str, data: bytes) -> Any:
    if not data:
        raise CloudIngestError(f"{filename}: file is empty")
    if len(data) > MAX_CLOUD_JSON_BYTES:
        raise CloudIngestError(f"{filename}: JSON file exceeds the size limit")
    try:
        return json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CloudIngestError(f"{filename}: invalid JSON") from exc


def _normalize_resource(raw: dict[str, Any], filename: str) -> dict[str, Any] | None:
    mode = _as_str(raw.get("mode"))
    if mode == "data":
        return None
    if mode and mode != "managed":
        raise CloudIngestError(f"{filename}: unsupported resource mode {mode}")
    resource_type = _as_str(raw.get("type"))
    resource_name = _as_str(raw.get("name"))
    address = _as_str(raw.get("address"))
    if not resource_type or not resource_name or not address:
        raise CloudIngestError(f"{filename}: resource is missing address/type/name")
    if len(address) > 512 or len(resource_type) > 256 or len(resource_name) > 256:
        raise CloudIngestError(f"{filename}: resource identifier exceeds the length limit")
    values = raw.get("values")
    if not isinstance(values, dict):
        raise CloudIngestError(f"{filename}: resource {address} values must be an object")
    configuration = raw.get("_configuration") if isinstance(raw.get("_configuration"), dict) else {}
    references = set(_extract_references(values))
    references.update(_config_references(configuration))
    secret_fields: list[str] = []
    sanitized = _sanitize_value(values, resource_type=resource_type, path="", secret_fields=secret_fields)
    if not isinstance(sanitized, dict):
        sanitized = {}
    provider = _provider_for_type(resource_type)
    category = _classify_category(resource_type)
    name = _display_name(resource_type, resource_name, sanitized)
    properties = dict(sanitized)
    properties["_references"] = sorted(references)
    properties["_secret_fields"] = sorted(set(secret_fields))
    properties["_has_inline_secret"] = bool(secret_fields)
    return {
        "address": address,
        "provider": provider,
        "resource_type": resource_type,
        "name": name,
        "category": category,
        "values": sanitized,
        "properties": properties,
        "references": sorted(references),
        "secret_fields": sorted(set(secret_fields)),
    }


def _find_parent_address(
    companion: dict[str, Any],
    parent_types: tuple[str, ...],
    ref_keys: tuple[str, ...],
    by_address: dict[str, dict[str, Any]],
) -> str | None:
    values = companion["values"]
    for key in ref_keys:
        raw = values.get(key)
        if isinstance(raw, str):
            match = REFERENCE_BASE_RE.match(raw.replace("${", "").strip())
            if match:
                address = match.group(1)
                parent = by_address.get(address)
                if parent and parent["resource_type"] in parent_types:
                    return address
    for ref in companion["references"]:
        parent = by_address.get(ref)
        if parent and parent["resource_type"] in parent_types:
            return ref
    return None


def _merge_companions(resources: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    by_address = {item["address"]: item for item in resources}
    merged_addresses: set[str] = set()
    merged_count = 0
    for companion in sorted(resources, key=lambda item: item["address"]):
        rule = COMPANION_RULES.get(companion["resource_type"])
        if not rule:
            continue
        parent_type, ref_keys, merge_key = rule
        parent_types = (parent_type,) if isinstance(parent_type, str) else tuple(parent_type)
        parent_address = _find_parent_address(companion, parent_types, ref_keys, by_address)
        if not parent_address:
            continue
        parent = by_address[parent_address]
        parent_values = parent["values"]
        parent_props = parent["properties"]
        if merge_key == "__security_group_rule__":
            direction = _as_str(companion["values"].get("type"), "ingress").lower()
            target_key = "egress" if direction == "egress" else "ingress"
            existing = parent_values.get(target_key)
            if existing is None:
                parent_values[target_key] = [companion["values"]]
            elif isinstance(existing, list):
                existing.append(companion["values"])
            else:
                parent_values[target_key] = [existing, companion["values"]]
            parent_props[target_key] = parent_values[target_key]
        else:
            existing = parent_values.get(merge_key)
            if existing is None:
                parent_values[merge_key] = companion["values"]
            elif isinstance(existing, list):
                existing.append(companion["values"])
            else:
                parent_values[merge_key] = [existing, companion["values"]]
            parent_props[merge_key] = parent_values[merge_key]
        parent["references"] = sorted(set(parent["references"]) | set(companion["references"]))
        parent["secret_fields"] = sorted(set(parent["secret_fields"]) | set(companion["secret_fields"]))
        parent["properties"]["_references"] = parent["references"]
        parent["properties"]["_secret_fields"] = parent["secret_fields"]
        parent["properties"]["_has_inline_secret"] = bool(parent["secret_fields"])
        parent["properties"]["_companion_types"] = sorted(
            set(parent["properties"].get("_companion_types", [])) | {companion["resource_type"]}
        )
        merged_addresses.add(companion["address"])
        merged_count += 1
    remaining = [item for item in resources if item["address"] not in merged_addresses]
    return remaining, merged_count


def _relation_type(source: dict[str, Any], target: dict[str, Any]) -> str:
    source_category = source["category"]
    target_category = target["category"]
    if target_category == "KEY":
        return "USES_KEY"
    if target_category == "SECRET":
        return "USES_SECRET"
    if target_category == "LOGGING":
        return "LOGS_TO"
    if source_category in {"COMPUTE", "SERVERLESS", "CONTAINER"} and target_category == "IAM":
        return "ASSUMES"
    if source_category == "IAM" and target_category == "IAM":
        if "group" in target["resource_type"].lower():
            return "MEMBER_OF"
        return "TRUSTS"
    if source_category == "NETWORK" and target_category == "NETWORK":
        return "ROUTES_TO"
    if source_category == "NETWORK" and target_category in {"COMPUTE", "DATABASE", "STORAGE", "CONTAINER", "SERVERLESS"}:
        return "CONTAINS"
    if source_category == "SECURITY" and target_category in {"COMPUTE", "DATABASE", "STORAGE", "CONTAINER", "SERVERLESS"}:
        return "PROTECTS"
    return "REFERENCES"


def _derive_relations(resources: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    by_address = {item["address"]: item for item in resources}
    relations: dict[tuple[str, str, str], dict[str, Any]] = {}
    skipped = 0

    def add(source: str, target: str, edge_type: str, properties: dict[str, Any] | None = None) -> None:
        nonlocal skipped
        if source == target or source not in by_address or target not in by_address:
            skipped += 1
            return
        key = (source, target, edge_type)
        if key in relations:
            return
        relations[key] = {
            "source_address": source,
            "target_address": target,
            "edge_type": edge_type,
            "properties": properties or {},
        }

    for resource in resources:
        for ref in resource["references"]:
            target = by_address.get(ref)
            if not target:
                skipped += 1
                continue
            edge_type = _relation_type(resource, target)
            add(resource["address"], target["address"], edge_type)
            if target["category"] in {"SECURITY", "NETWORK"} and open_ingress_rules(target["values"]):
                add(target["address"], resource["address"], "ALLOWS_INGRESS")
            if resource["category"] in {"COMPUTE", "SERVERLESS", "CONTAINER"} and target["category"] == "IAM":
                add(resource["address"], target["address"], "ASSUMES")
            if target["category"] == "KEY":
                add(resource["address"], target["address"], "ENCRYPTS_WITH")

    public_resources = [item for item in resources if item["is_public"]]
    if public_resources:
        internet_address = "INTERNET"
        if internet_address not in by_address:
            resources.append(
                {
                    "address": internet_address,
                    "provider": "OTHER",
                    "resource_type": "INTERNET",
                    "name": "INTERNET",
                    "category": "NETWORK",
                    "values": {},
                    "properties": {
                        "_synthetic": True,
                        "_references": [],
                        "_secret_fields": [],
                        "_has_inline_secret": False,
                    },
                    "references": [],
                    "secret_fields": [],
                    "is_public": True,
                    "is_crown_jewel": False,
                }
            )
            by_address[internet_address] = resources[-1]
        for resource in public_resources:
            add(internet_address, resource["address"], "EXPOSES")

    ordered = sorted(relations.values(), key=lambda item: (item["source_address"], item["target_address"], item["edge_type"]))
    return ordered, skipped


def _finalize_resources(resources: list[dict[str, Any]]) -> list[ParsedCloudResource]:
    out: list[ParsedCloudResource] = []
    for item in sorted(resources, key=lambda entry: entry["address"]):
        values = item["values"]
        category = _classify_category(item["resource_type"])
        is_public = bool(item.get("is_public")) or _is_public_resource(item["resource_type"], category, values)
        is_crown = bool(item.get("is_crown_jewel")) or _is_crown_jewel(category, values)
        properties = dict(item["properties"])
        properties["_is_public"] = is_public
        properties["_is_crown_jewel"] = is_crown
        properties["_provider"] = item["provider"]
        properties["_resource_type"] = item["resource_type"]
        properties["_category"] = category
        properties["_open_ingress"] = bool(open_ingress_rules(values)) if category in {"SECURITY", "NETWORK"} else False
        properties["_iam_wildcard"] = bool(_values_have_wildcard_policy(values)) if category == "IAM" else False
        metadata = values.get("metadata_options") if isinstance(values.get("metadata_options"), dict) else {}
        http_tokens = str(metadata.get("http_tokens") or "").strip().lower()
        properties["_imdsv1"] = bool(
            item["provider"] == "AWS"
            and category == "COMPUTE"
            and "instance" in item["resource_type"].lower()
            and http_tokens != "required"
        )
        out.append(
            ParsedCloudResource(
                address=item["address"],
                provider=item["provider"],
                resource_type=item["resource_type"],
                name=item["name"],
                category=category,
                is_public=is_public,
                is_crown_jewel=is_crown,
                properties=properties,
            )
        )
    return out


def parse_cloud_files(files: list[tuple[str, bytes]]) -> ParsedCloudGraph:
    if not files:
        raise CloudIngestError("At least one Terraform JSON or ZIP file is required")
    raw_resources: list[dict[str, Any]] = []
    file_names: list[str] = []
    records = 0
    for filename, data in files:
        if len(data) > MAX_CLOUD_UPLOAD_BYTES:
            raise CloudIngestError(f"{filename}: file exceeds the upload size limit")
        lower = filename.lower()
        if lower.endswith(".zip"):
            entries = _parse_zip_bytes(filename, data)
            file_names.append(filename)
            for entry_name, entry_data in entries:
                payload = _parse_json_bytes(f"{filename}:{entry_name}", entry_data)
                resources, _ = _parse_json_document(payload, f"{filename}:{entry_name}")
                for item in resources:
                    normalized = _normalize_resource(item, f"{filename}:{entry_name}")
                    if normalized is not None:
                        raw_resources.append(normalized)
                        records += 1
        elif lower.endswith(".json"):
            payload = _parse_json_bytes(filename, data)
            resources, _ = _parse_json_document(payload, filename)
            file_names.append(filename)
            for item in resources:
                normalized = _normalize_resource(item, filename)
                if normalized is not None:
                    raw_resources.append(normalized)
                    records += 1
        else:
            raise CloudIngestError(f"{filename}: only .json and .zip Terraform files are supported")
        if len(raw_resources) > MAX_CLOUD_RESOURCES:
            raise CloudIngestError("Terraform input exceeds the resource limit")
    if not raw_resources:
        raise CloudIngestError("No managed Terraform resources were found")
    deduped: dict[str, dict[str, Any]] = {}
    for item in raw_resources:
        deduped[item["address"]] = item
    resources = list(deduped.values())
    resources, merged_companions = _merge_companions(resources)
    for item in resources:
        values = item["values"]
        category = _classify_category(item["resource_type"])
        item["is_public"] = _is_public_resource(item["resource_type"], category, values)
        item["is_crown_jewel"] = _is_crown_jewel(category, values)
        item["name"] = _display_name(item["resource_type"], item["address"].split(".", 1)[-1], values)
    relations, skipped = _derive_relations(resources)
    parsed_resources = _finalize_resources(resources)
    parsed_relations = [
        ParsedCloudRelation(
            source_address=item["source_address"],
            target_address=item["target_address"],
            edge_type=item["edge_type"],
            properties=item["properties"],
        )
        for item in relations
    ]
    secret_fields = sum(len(item["secret_fields"]) for item in resources)
    return ParsedCloudGraph(
        resources=parsed_resources,
        relations=parsed_relations,
        files=file_names,
        records=records,
        skipped_relations=skipped,
        merged_companions=merged_companions,
        secret_fields=secret_fields,
    )
