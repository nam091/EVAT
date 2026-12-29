#!/usr/bin/env python3
"""Convert bridgecrewio/terragoat Terraform sources into terraform show -json fixtures.

The adapter parses the Terraform HCL subset used by Terragoat (AWS/Azure/GCP)
and emits Terraform 1.2 Plan JSON (planned_values + configuration) and State
JSON (values) without requiring a Terraform binary or cloud credentials.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SOURCE = ROOT / "benchmarks/datasets/terragoat/terraform"
DEFAULT_OUT_DIR = ROOT / "benchmarks/reports/terragoat_tfjson"
CLOUDS = ("aws", "azure", "gcp")
PROVIDER_BY_PREFIX = {
    "aws_": "registry.terraform.io/hashicorp/aws",
    "azurerm_": "registry.terraform.io/hashicorp/azurerm",
    "azuread_": "registry.terraform.io/hashicorp/azuread",
    "google_": "registry.terraform.io/hashicorp/google",
    "random_": "registry.terraform.io/hashicorp/random",
    "null_": "registry.terraform.io/hashicorp/null",
}
IDENTIFIER_KEYS = {
    "name",
    "bucket",
    "bucket_name",
    "user",
    "key_vault_name",
    "account_name",
    "cluster_name",
    "function_name",
    "repository_name",
    "db_name",
    "identifier",
    "display_name",
    "key_name",
    "secret_name",
    "vault_name",
    "resource_group_name",
    "server_name",
    "database_name",
    "instance_name",
    "network_name",
    "subnet_name",
    "firewall_name",
    "domain_name",
    "queue_name",
    "topic_name",
    "table_name",
    "workspace_name",
    "app_name",
    "site_name",
    "storage_account_name",
}
STRUCTURAL_VALUES = {
    "default",
    "private",
    "public",
    "true",
    "false",
    "null",
    "dev",
    "prod",
    "test",
    "staging",
    "enabled",
    "disabled",
    "required",
    "optional",
    "all",
    "any",
    "none",
    "allow",
    "deny",
    "ingress",
    "egress",
    "tcp",
    "udp",
    "icmp",
    "aws",
    "azure",
    "gcp",
    "us-east-1",
    "us-west-2",
    "eastus",
    "westus",
    "east us",
    "us-central1",
    "us-central1-a",
}


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int


@dataclass
class HclBlock:
    kind: str
    labels: list[str]
    attrs: dict[str, Any] = field(default_factory=dict)
    blocks: list["HclBlock"] = field(default_factory=list)


class HclError(ValueError):
    pass


def _decode_string(raw: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(raw):
        char = raw[index]
        if char != "\\":
            out.append(char)
            index += 1
            continue
        index += 1
        if index >= len(raw):
            break
        esc = raw[index]
        index += 1
        mapping = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
        if esc in mapping:
            out.append(mapping[esc])
        elif esc == "u" and index + 4 <= len(raw):
            try:
                out.append(chr(int(raw[index : index + 4], 16)))
            except ValueError:
                out.append("\\u")
            index += 4
        else:
            out.append(esc)
    return "".join(out)


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    index = 0
    line = 1
    length = len(text)
    while index < length:
        char = text[index]
        if char in " \t\r":
            index += 1
            continue
        if char == "\n":
            tokens.append(Token("NEWLINE", "\n", line))
            line += 1
            index += 1
            continue
        if char == "#" or (char == "/" and index + 1 < length and text[index + 1] == "/"):
            while index < length and text[index] != "\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and text[index + 1] == "*":
            index += 2
            while index + 1 < length and not (text[index] == "*" and text[index + 1] == "/"):
                if text[index] == "\n":
                    line += 1
                index += 1
            index += 2
            continue
        if char == "<" and index + 1 < length and text[index + 1] == "<":
            start_line = line
            index += 2
            strip_indent = False
            if index < length and text[index] == "-":
                strip_indent = True
                index += 1
            marker_start = index
            while index < length and (text[index].isalnum() or text[index] in "_-"):
                index += 1
            marker = text[marker_start:index]
            if not marker:
                raise HclError(f"Invalid heredoc marker at line {start_line}")
            while index < length and text[index] != "\n":
                index += 1
            if index < length:
                index += 1
                line += 1
            body_lines: list[str] = []
            while index < length:
                line_end = text.find("\n", index)
                if line_end == -1:
                    line_end = length
                current = text[index:line_end]
                if current.strip() == marker:
                    index = line_end + (1 if line_end < length else 0)
                    if line_end < length:
                        line += 1
                    break
                body_lines.append(current)
                index = line_end + (1 if line_end < length else 0)
                if line_end < length:
                    line += 1
            else:
                raise HclError(f"Unterminated heredoc {marker} at line {start_line}")
            if strip_indent and body_lines:
                non_empty = [len(item) - len(item.lstrip()) for item in body_lines if item.strip()]
                indent = min(non_empty) if non_empty else 0
                body_lines = [item[indent:] if len(item) >= indent else item for item in body_lines]
            tokens.append(Token("STRING", "\n".join(body_lines), start_line))
            continue
        if char == '"':
            start_line = line
            index += 1
            raw: list[str] = []
            interp_depth = 0
            while index < length:
                current = text[index]
                if current == "\\":
                    raw.append(current)
                    index += 1
                    if index < length:
                        raw.append(text[index])
                        index += 1
                    continue
                if current == "$" and index + 1 < length and text[index + 1] == "{":
                    raw.append("${")
                    index += 2
                    interp_depth += 1
                    continue
                if interp_depth > 0:
                    if current == "{":
                        interp_depth += 1
                    elif current == "}":
                        interp_depth -= 1
                    if current == "\n":
                        line += 1
                    raw.append(current)
                    index += 1
                    continue
                if current == '"':
                    index += 1
                    break
                if current == "\n":
                    line += 1
                raw.append(current)
                index += 1
            else:
                raise HclError(f"Unterminated string at line {start_line}")
            tokens.append(Token("STRING", _decode_string("".join(raw)), start_line))
            continue
        if char.isdigit() or (char == "-" and index + 1 < length and text[index + 1].isdigit()):
            start = index
            index += 1
            while index < length and (text[index].isdigit() or text[index] == "."):
                index += 1
            tokens.append(Token("NUMBER", text[start:index], line))
            continue
        if char.isalpha() or char == "_":
            start = index
            index += 1
            while index < length and (text[index].isalnum() or text[index] in "_-"):
                index += 1
            tokens.append(Token("IDENT", text[start:index], line))
            continue
        tokens.append(Token("PUNCT", char, line))
        index += 1
    return tokens


class HclParser:
    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.pos = 0

    def peek(self, offset: int = 0) -> Token | None:
        index = self.pos + offset
        return self.tokens[index] if index < len(self.tokens) else None

    def pop(self) -> Token:
        token = self.peek()
        if token is None:
            raise HclError("Unexpected end of HCL input")
        self.pos += 1
        return token

    def skip_separators(self) -> None:
        while self.peek() and (self.peek().kind == "NEWLINE" or (self.peek().kind == "PUNCT" and self.peek().value == ",")):
            self.pos += 1

    def skip_newlines(self) -> None:
        while self.peek() and self.peek().kind == "NEWLINE":
            self.pos += 1

    def parse_file(self) -> list[HclBlock]:
        blocks: list[HclBlock] = []
        while self.peek():
            self.skip_separators()
            token = self.peek()
            if token is None:
                break
            if token.kind != "IDENT":
                self.pos += 1
                continue
            keyword = self.pop().value
            labels: list[str] = []
            while self.peek() and not (self.peek().kind == "PUNCT" and self.peek().value == "{"):
                current = self.pop()
                if current.kind in {"STRING", "IDENT"}:
                    labels.append(current.value)
                elif current.kind == "NEWLINE":
                    continue
                else:
                    break
            if not self.peek() or self.peek().value != "{":
                continue
            self.pop()
            attrs, nested = self.parse_body()
            blocks.append(HclBlock(keyword, labels, attrs, nested))
        return blocks

    def parse_body(self) -> tuple[dict[str, Any], list[HclBlock]]:
        attrs: dict[str, Any] = {}
        blocks: list[HclBlock] = []
        while self.peek():
            self.skip_separators()
            token = self.peek()
            if token is None:
                break
            if token.kind == "PUNCT" and token.value == "}":
                self.pop()
                break
            if token.kind not in {"IDENT", "STRING"}:
                self.pos += 1
                continue
            key = self.pop().value
            self.skip_newlines()
            nxt = self.peek()
            if nxt and nxt.kind == "PUNCT" and nxt.value in {"=", ":"}:
                self.pop()
                attrs[key] = self.parse_value()
                continue
            labels: list[str] = []
            while self.peek() and not (self.peek().kind == "PUNCT" and self.peek().value == "{"):
                current = self.pop()
                if current.kind in {"STRING", "IDENT"}:
                    labels.append(current.value)
                elif current.kind == "NEWLINE":
                    continue
                else:
                    break
            if self.peek() and self.peek().value == "{":
                self.pop()
                nested_attrs, nested_blocks = self.parse_body()
                blocks.append(HclBlock(key, labels, nested_attrs, nested_blocks))
            else:
                attrs[key] = None
        return attrs, blocks

    def parse_value(self) -> Any:
        self.skip_newlines()
        token = self.peek()
        if token is None:
            return None
        if token.kind == "PUNCT" and token.value == "{":
            self.pop()
            return self.parse_object()
        if token.kind == "PUNCT" and token.value == "[":
            self.pop()
            return self.parse_list()
        if token.kind == "STRING":
            self.pop()
            return token.value
        if token.kind == "NUMBER":
            self.pop()
            number = token.value
            return float(number) if "." in number else int(number)
        if token.kind == "IDENT":
            name = token.value
            if name in {"true", "false"}:
                self.pop()
                return name == "true"
            if name == "null":
                self.pop()
                return None
            if self.peek(1) and self.peek(1).kind == "PUNCT" and self.peek(1).value == "(":
                return self.parse_function()
            raw = self.parse_raw_expression()
            return f"${{{raw}}}" if raw else ""
        if token.kind == "PUNCT" and token.value == "(":
            self.pop()
            value = self.parse_value()
            if self.peek() and self.peek().value == ")":
                self.pop()
            return value
        raw = self.parse_raw_expression()
        return f"${{{raw}}}" if raw else None

    def parse_object(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        while self.peek():
            self.skip_separators()
            token = self.peek()
            if token is None:
                break
            if token.kind == "PUNCT" and token.value == "}":
                self.pop()
                break
            if token.kind not in {"IDENT", "STRING"}:
                self.pos += 1
                continue
            key = self.pop().value
            self.skip_newlines()
            if self.peek() and self.peek().kind == "PUNCT" and self.peek().value in {"=", ":"}:
                self.pop()
                out[key] = self.parse_value()
            else:
                out[key] = None
        return out

    def parse_list(self) -> list[Any]:
        out: list[Any] = []
        while self.peek():
            self.skip_separators()
            token = self.peek()
            if token is None:
                break
            if token.kind == "PUNCT" and token.value == "]":
                self.pop()
                break
            out.append(self.parse_value())
        return out

    def parse_function(self) -> Any:
        name = self.pop().value
        if not self.peek() or self.peek().value != "(":
            return f"${{{name}}}"
        self.pop()
        args: list[Any] = []
        while self.peek():
            self.skip_separators()
            token = self.peek()
            if token is None:
                break
            if token.kind == "PUNCT" and token.value == ")":
                self.pop()
                break
            args.append(self.parse_value())
        if name == "merge":
            merged: dict[str, Any] = {}
            for arg in args:
                if isinstance(arg, dict):
                    merged.update(arg)
            return merged
        if name == "concat":
            out: list[Any] = []
            for arg in args:
                if isinstance(arg, list):
                    out.extend(arg)
                else:
                    out.append(arg)
            return out
        if name == "jsonencode" and args:
            return args[0]
        if name == "toset" and args:
            return args[0]
        if name == "list" and args:
            return args
        if name == "map" and args:
            return {str(args[i]): args[i + 1] for i in range(0, len(args) - 1, 2)}
        if name == "file" and args:
            return f"${{file({json.dumps(args[0])})}}"
        return f"${{{name}({', '.join(json.dumps(arg, ensure_ascii=False) for arg in args)})}}"

    def parse_raw_expression(self) -> str:
        parts: list[str] = []
        depth = 0
        while self.peek():
            token = self.peek()
            if token.kind == "NEWLINE" and depth == 0:
                break
            if token.kind == "PUNCT":
                if token.value in "([{":
                    depth += 1
                elif token.value in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif token.value == "," and depth == 0:
                    break
            if token.kind == "NEWLINE":
                parts.append(" ")
                self.pos += 1
                continue
            parts.append(token.value)
            self.pos += 1
        return "".join(parts).strip()


def _block_to_value(block: HclBlock) -> Any:
    value: dict[str, Any] = dict(block.attrs)
    grouped: dict[str, list[Any]] = {}
    for child in block.blocks:
        grouped.setdefault(child.kind, []).append(_block_to_value(child))
    for key, items in grouped.items():
        value[key] = items[0] if len(items) == 1 else items
    return value


def _collect_blocks(blocks: list[HclBlock]) -> tuple[list[HclBlock], dict[str, Any], dict[str, Any], dict[tuple[str, str], dict[str, Any]]]:
    resources: list[HclBlock] = []
    locals_map: dict[str, Any] = {}
    variables: dict[str, Any] = {}
    data_blocks: dict[tuple[str, str], dict[str, Any]] = {}
    for block in blocks:
        if block.kind == "resource" and len(block.labels) >= 2:
            resources.append(block)
        elif block.kind == "locals":
            locals_map.update(block.attrs)
            for child in block.blocks:
                locals_map[child.kind] = _block_to_value(child)
        elif block.kind == "variable" and block.labels:
            variables[block.labels[0]] = block.attrs.get("default")
        elif block.kind == "data" and len(block.labels) >= 2:
            data_blocks[(block.labels[0], block.labels[1])] = _block_to_value(block)
    return resources, locals_map, variables, data_blocks


def _lookup_path(value: Any, path: list[str]) -> Any:
    current = value
    for part in path:
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _resolve_string(
    text: str,
    locals_map: dict[str, Any],
    variables: dict[str, Any],
    data_blocks: dict[tuple[str, str], dict[str, Any]],
    resource_addresses: set[str],
    depth: int = 0,
) -> Any:
    if depth > 12:
        return text
    pattern = re.compile(r"\$\{([^{}]+)\}")
    matches = list(pattern.finditer(text))
    if not matches:
        return text
    if len(matches) == 1 and matches[0].span() == (0, len(text)):
        expr = matches[0].group(1).strip()
        resolved = _resolve_expr(expr, locals_map, variables, data_blocks, resource_addresses, depth + 1)
        return resolved
    out = text
    for match in reversed(matches):
        expr = match.group(1).strip()
        resolved = _resolve_expr(expr, locals_map, variables, data_blocks, resource_addresses, depth + 1)
        if isinstance(resolved, (dict, list)):
            replacement = json.dumps(resolved, ensure_ascii=False)
        elif resolved is None:
            replacement = ""
        else:
            replacement = str(resolved)
        out = out[: match.start()] + replacement + out[match.end() :]
    return out


def _resolve_expr(
    expr: str,
    locals_map: dict[str, Any],
    variables: dict[str, Any],
    data_blocks: dict[tuple[str, str], dict[str, Any]],
    resource_addresses: set[str],
    depth: int,
) -> Any:
    expr = expr.strip()
    if not expr:
        return expr
    if expr in {"true", "false"}:
        return expr == "true"
    if expr == "null":
        return None
    if re.fullmatch(r"-?\d+", expr):
        return int(expr)
    if re.fullmatch(r"-?\d+\.\d+", expr):
        return float(expr)
    if expr.startswith("local."):
        parts = expr.split(".")[1:]
        value = _lookup_path(locals_map, parts)
        if isinstance(value, str):
            return _resolve_string(value, locals_map, variables, data_blocks, resource_addresses, depth)
        return value
    if expr.startswith("var."):
        name = expr.split(".", 1)[1]
        value = variables.get(name)
        if isinstance(value, str):
            return _resolve_string(value, locals_map, variables, data_blocks, resource_addresses, depth)
        return value
    if expr.startswith("path."):
        return "."
    if expr.startswith("data."):
        parts = expr.split(".")
        if len(parts) >= 3:
            key = (parts[1], parts[2])
            body = data_blocks.get(key)
            if body is not None:
                attr = ".".join(parts[3:]) if len(parts) > 3 else ""
                if attr == "json":
                    return json.dumps(body, ensure_ascii=False, sort_keys=True)
                if attr and attr in body:
                    return body[attr]
                if parts[1] == "aws_caller_identity" and attr == "account_id":
                    return "123456789012"
                if parts[1] == "aws_ami" and attr == "id":
                    return "ami-0123456789abcdef0"
                if parts[1] == "azurerm_client_config" and attr in {"tenant_id", "object_id"}:
                    return "00000000-0000-0000-0000-000000000000"
                if parts[1] == "azurerm_subscription" and attr == "subscription_id":
                    return "00000000-0000-0000-0000-000000000000"
                if parts[1] == "google_compute_zones" and attr == "names":
                    return ["us-central1-a"]
        return f"${{{expr}}}"
    if expr.startswith("random_string."):
        return "random-string"
    if expr.startswith("count."):
        return "0"
    if expr.startswith("module."):
        return f"${{{expr}}}"
    if expr in resource_addresses:
        return f"${{{expr}}}"
    base = ".".join(expr.split(".")[:2])
    if base in resource_addresses:
        return f"${{{expr}}}"
    if expr.startswith("aws_") or expr.startswith("azurerm_") or expr.startswith("google_") or expr.startswith("random_"):
        return f"${{{expr}}}"
    return f"${{{expr}}}"


def _resolve_value(
    value: Any,
    locals_map: dict[str, Any],
    variables: dict[str, Any],
    data_blocks: dict[tuple[str, str], dict[str, Any]],
    resource_addresses: set[str],
) -> Any:
    if isinstance(value, str):
        return _resolve_string(value, locals_map, variables, data_blocks, resource_addresses)
    if isinstance(value, list):
        return [_resolve_value(item, locals_map, variables, data_blocks, resource_addresses) for item in value]
    if isinstance(value, dict):
        return {key: _resolve_value(item, locals_map, variables, data_blocks, resource_addresses) for key, item in value.items()}
    return value


def _references_in(value: Any) -> list[str]:
    refs: set[str] = set()
    if isinstance(value, str):
        for match in re.finditer(r"\$\{([^{}]+)\}", value):
            expr = match.group(1).strip()
            parts = expr.split(".")
            if len(parts) >= 2 and not expr.startswith(("local.", "var.", "path.", "data.", "module.", "count.", "random_string.")):
                refs.add(".".join(parts[:2]))
    elif isinstance(value, list):
        for item in value:
            refs.update(_references_in(item))
    elif isinstance(value, dict):
        for item in value.values():
            refs.update(_references_in(item))
    return sorted(refs)


def _provider_name(resource_type: str) -> str:
    for prefix, provider in PROVIDER_BY_PREFIX.items():
        if resource_type.startswith(prefix):
            return provider
    return "registry.terraform.io/hashicorp/unknown"


def _load_cloud_resources(source: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    all_blocks: list[HclBlock] = []
    source_files: list[Path] = []
    for cloud in CLOUDS:
        cloud_dir = source / cloud
        if not cloud_dir.exists():
            continue
        for path in sorted(cloud_dir.rglob("*.tf")):
            source_files.append(path)
            all_blocks.extend(HclParser(tokenize(path.read_text(encoding="utf-8"))).parse_file())
    resources, locals_map, variables, data_blocks = _collect_blocks(all_blocks)
    addresses = {f"{block.labels[0]}.{block.labels[1]}" for block in resources}
    out: list[dict[str, Any]] = []
    for block in resources:
        resource_type, resource_name = block.labels[0], block.labels[1]
        if resource_type.startswith(("random_", "null_")):
            continue
        raw_values = _block_to_value(block)
        values = _resolve_value(raw_values, locals_map, variables, data_blocks, addresses)
        address = f"{resource_type}.{resource_name}"
        out.append(
            {
                "address": address,
                "mode": "managed",
                "type": resource_type,
                "name": resource_name,
                "provider_name": _provider_name(resource_type),
                "schema_version": 0,
                "values": values,
                "sensitive_values": {},
            }
        )
    out.sort(key=lambda item: item["address"])
    dataset_hash = hashlib.sha256()
    for path in sorted(source_files):
        rel = path.relative_to(source).as_posix()
        dataset_hash.update(rel.encode("utf-8"))
        dataset_hash.update(b"\0")
        dataset_hash.update(path.read_bytes())
        dataset_hash.update(b"\0")
    meta = {
        "source_files": [path.relative_to(source).as_posix() for path in sorted(source_files)],
        "dataset_sha256": dataset_hash.hexdigest(),
    }
    return out, meta


def _configuration_resource(resource: dict[str, Any]) -> dict[str, Any]:
    expressions: dict[str, Any] = {}
    for key, value in resource["values"].items():
        refs = _references_in(value)
        if refs:
            expressions[key] = {"references": refs}
        else:
            expressions[key] = {"constant_value": value}
    return {
        "address": resource["address"],
        "mode": resource["mode"],
        "type": resource["type"],
        "name": resource["name"],
        "provider_config_key": resource["type"].split("_", 1)[0],
        "expressions": expressions,
        "schema_version": 0,
    }


def _collect_identifiers(resources: list[dict[str, Any]]) -> list[str]:
    identifiers: set[str] = set()
    for resource in resources:
        identifiers.add(resource["address"])
        values = resource.get("values") or {}
        for key in IDENTIFIER_KEYS:
            value = values.get(key)
            if (
                isinstance(value, str)
                and "${" not in value
                and "\n" not in value
                and not value.lstrip().startswith(("{", "["))
                and not value.startswith(("arn:", "roles/", "http://", "https://"))
                and len(value) >= 3
                and value.lower() not in STRUCTURAL_VALUES
            ):
                identifiers.add(value)
    return sorted(identifiers)


def _blind_rename(resources: list[dict[str, Any]], seed: int) -> tuple[list[dict[str, Any]], dict[str, str]]:
    digest = hashlib.sha256(str(seed).encode("utf-8")).hexdigest()
    ordered = sorted(resources, key=lambda item: item["address"])
    address_map: dict[str, str] = {}
    identifier_map: dict[str, str] = {}
    for index, resource in enumerate(ordered, start=1):
        new_name = f"r{index:03d}"
        address_map[resource["address"]] = f"{resource['type']}.{new_name}"
    identifiers = _collect_identifiers(resources)
    for index, identifier in enumerate(identifiers, start=1):
        if identifier in address_map:
            continue
        token = hashlib.sha256(f"{seed}|{digest}|{identifier}".encode("utf-8")).hexdigest()[:10]
        identifier_map[identifier] = f"renamed-{token}-{index:03d}"
    identifier_map["terragoat"] = f"renamed-{digest[:10]}-repo"
    identifier_map["bridgecrewio"] = f"renamed-{digest[:10]}-org"
    identifier_map["123456789012-acme-dev"] = f"renamed-{digest[:10]}-prefix"

    def replace_text(text: str) -> str:
        out = text
        for original, replacement in sorted(address_map.items(), key=lambda item: -len(item[0])):
            if original and original in out:
                out = out.replace(original, replacement)
        for original, replacement in sorted(identifier_map.items(), key=lambda item: -len(item[0])):
            if original and original in out:
                out = out.replace(original, replacement)
        return out

    def transform(value: Any) -> Any:
        if isinstance(value, str):
            return replace_text(value)
        if isinstance(value, list):
            return [transform(item) for item in value]
        if isinstance(value, dict):
            return {key: transform(item) for key, item in value.items()}
        return value

    renamed: list[dict[str, Any]] = []
    for resource in ordered:
        new_address = address_map[resource["address"]]
        new_name = new_address.split(".", 1)[1]
        renamed.append(
            {
                **resource,
                "address": new_address,
                "name": new_name,
                "values": transform(resource["values"]),
            }
        )
    return renamed, identifier_map


def _write_json(path: Path, payload: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n"
    path.write_text(data, encoding="utf-8")
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def build(source: Path, out_dir: Path, *, blind_seed: int | None = None) -> dict[str, Any]:
    resources, meta = _load_cloud_resources(source)
    identifiers = _collect_identifiers(resources)
    if blind_seed is not None:
        resources, identifier_map = _blind_rename(resources, blind_seed)
    else:
        identifier_map = {}
    plan = {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "planned_values": {
            "root_module": {
                "resources": resources,
                "child_modules": [],
            }
        },
        "configuration": {
            "root_module": {
                "resources": [_configuration_resource(resource) for resource in resources],
                "child_modules": [],
            }
        },
    }
    state = {
        "format_version": "1.2",
        "terraform_version": "1.9.0",
        "values": {
            "root_module": {
                "resources": resources,
                "child_modules": [],
            }
        },
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    plan_path = out_dir / "terragoat_plan.json"
    state_path = out_dir / "terragoat_state.json"
    plan_sha = _write_json(plan_path, plan)
    state_sha = _write_json(state_path, state)
    adapter_sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    by_provider: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for resource in resources:
        prefix = resource["type"].split("_", 1)[0]
        provider = {"aws": "AWS", "azurerm": "AZURE", "azuread": "AZURE", "google": "GCP"}.get(prefix, "OTHER")
        by_provider[provider] = by_provider.get(provider, 0) + 1
        by_type[resource["type"]] = by_type.get(resource["type"], 0) + 1
    manifest = {
        "dataset": "bridgecrewio/terragoat",
        "source": str(source),
        "clouds": list(CLOUDS),
        "format_version": "1.2",
        "files": ["terragoat_plan.json", "terragoat_state.json"],
        "files_sha256": {"terragoat_plan.json": plan_sha, "terragoat_state.json": state_sha},
        "dataset_sha256": meta["dataset_sha256"],
        "source_files": meta["source_files"],
        "adapter_sha256": adapter_sha,
        "blind_rename_seed": blind_seed,
        "blind_rename": blind_seed is not None,
        "counts": {
            "resources": len(resources),
            "by_provider": dict(sorted(by_provider.items())),
            "by_type": dict(sorted(by_type.items())),
        },
        "identifiers": identifiers if blind_seed is None else [],
        "renamed_identifiers": identifier_map if blind_seed is not None else {},
    }
    manifest_sha = _write_json(out_dir / "manifest.json", manifest)
    manifest["manifest_sha256"] = manifest_sha
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=str(DEFAULT_SOURCE))
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    parser.add_argument("--blind-rename-seed", type=int, default=None)
    args = parser.parse_args()
    manifest = build(Path(args.source), Path(args.out_dir), blind_seed=args.blind_rename_seed)
    print(json.dumps(manifest, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
