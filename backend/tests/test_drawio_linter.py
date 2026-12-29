from __future__ import annotations

from pathlib import Path

from app.engines.drawio_linter import lint_drawio, lint_drawio_file

SAMPLE_DIR = Path(__file__).parent / "fixtures" / "sample_data"

ASSETS = {
    "ext-user": {"asset_key": "ext-user"},
    "ing-public": {"asset_key": "ing-public"},
    "svc-auth": {"asset_key": "svc-auth"},
    "svc-payment-gw": {"asset_key": "svc-payment-gw"},
    "svc-worker-recon": {"asset_key": "svc-worker-recon"},
    "svc-worker-notify": {"asset_key": "svc-worker-notify"},
    "db-core": {"asset_key": "db-core"},
}
FLOWS = {
    "ext-user->svc-auth:https-login": {},
    "ext-user->svc-payment-gw:https-webhook": {},
    "svc-payment-gw->db-core:postgres-tls": {},
}


def _wrap(inner: str) -> bytes:
    return (
        '<mxfile host="app.diagrams.net"><diagram id="d1" name="DFD"><mxGraphModel><root>'
        '<mxCell id="0"/><mxCell id="1" parent="0"/>'
        + inner
        + "</root></mxGraphModel></diagram></mxfile>"
    ).encode("utf-8")


def _node(cell_id: str, asset_key: str | None) -> str:
    attr = f' asset_key="{asset_key}"' if asset_key is not None else ""
    return f'<object label="n" id="{cell_id}"{attr}><mxCell vertex="1" parent="1"/></object>'


def _edge(cell_id: str, src: str, tgt: str, flow_key: str | None) -> str:
    attr = f' flow_key="{flow_key}"' if flow_key is not None else ""
    return f'<object label="e" id="{cell_id}"{attr}><mxCell edge="1" parent="1" source="{src}" target="{tgt}"/></object>'


def _codes(xml: bytes) -> set[str]:
    return {e.code for e in lint_drawio(xml, ASSETS, FLOWS).errors}


def test_sample_diagram_passes_lint() -> None:
    result = lint_drawio_file(SAMPLE_DIR / "sample_system_dfd_v0.drawio", ASSETS, FLOWS)
    assert result.ok, [e.as_dict() for e in result.errors]
    assert set(result.assets) == set(ASSETS)
    assert set(result.flows) == set(FLOWS)
    assert result.warnings == []


def test_invalid_xml_is_rejected() -> None:
    result = lint_drawio(b"<mxfile><diagram>", ASSETS, FLOWS)
    assert not result.ok
    assert result.errors[0].code == "INVALID_XML"


def test_no_graph_is_rejected() -> None:
    result = lint_drawio(b"<mxfile><diagram id='d1' name='empty'/></mxfile>", ASSETS, FLOWS)
    assert not result.ok
    assert "NO_GRAPH" in {e.code for e in result.errors}


def test_compressed_diagram_is_supported() -> None:
    import base64
    import urllib.parse
    import zlib

    inner = (
        '<mxGraphModel><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
        + _node("c1", "svc-auth")
        + _node("c2", "db-core")
        + _edge("e1", "c1", "c2", "svc-payment-gw->db-core:postgres-tls")
        + "</root></mxGraphModel>"
    )
    raw = urllib.parse.quote(inner).encode("utf-8")
    compressed = zlib.compress(raw)[2:-4]
    encoded = base64.b64encode(compressed).decode("ascii")
    xml = f'<mxfile><diagram id="d1" name="DFD">{encoded}</diagram></mxfile>'.encode("utf-8")
    result = lint_drawio(xml, ASSETS, FLOWS)
    # FLOW_ENDPOINT_MISMATCH because the edge connects svc-auth -> db-core but flow_key says svc-payment-gw -> db-core
    assert "FLOW_ENDPOINT_MISMATCH" in {e.code for e in result.errors}


def test_bad_asset_key_and_orphan_asset() -> None:
    codes = _codes(_wrap(_node("c1", "Bad_Key") + _node("c2", "unknown-asset")))
    assert "BAD_ASSET_KEY" in codes
    assert "ORPHAN_ASSET" in codes


def test_duplicate_asset_key_detected() -> None:
    codes = _codes(_wrap(_node("c1", "svc-auth") + _node("c2", "svc-auth")))
    assert "DUPLICATE_ASSET_KEY" in codes


def test_dangling_edge_detected() -> None:
    dangling = '<object label="e" id="e1" flow_key="ext-user->svc-auth:https-login"><mxCell edge="1" parent="1" source="c1"/></object>'
    codes = _codes(_wrap(_node("c1", "svc-auth") + dangling))
    assert "DANGLING_EDGE" in codes


def test_bad_flow_key_and_flow_ref_missing() -> None:
    codes = _codes(
        _wrap(
            _node("c1", "ext-user")
            + _node("c2", "svc-auth")
            + _edge("e1", "c1", "c2", "not-a-flow-key")
            + _edge("e2", "c1", "c2", "ext-user->ghost-asset:https")
        )
    )
    assert "BAD_FLOW_KEY" in codes
    assert "FLOW_REF_MISSING" in codes


def test_flow_endpoint_mismatch_detected() -> None:
    codes = _codes(
        _wrap(
            _node("c1", "ext-user")
            + _node("c2", "svc-auth")
            + _edge("e1", "c1", "c2", "ext-user->svc-payment-gw:https-webhook")
        )
    )
    assert "FLOW_ENDPOINT_MISMATCH" in codes


def test_flow_endpoint_without_asset_key_detected() -> None:
    codes = _codes(
        _wrap(
            _node("c1", "ext-user")
            + _node("c2", None)
            + _edge("e1", "c1", "c2", "ext-user->svc-auth:https-login")
        )
    )
    assert "FLOW_ENDPOINT_NO_ASSET_KEY" in codes


def test_duplicate_and_unregistered_flow_detected() -> None:
    codes = _codes(
        _wrap(
            _node("c1", "ext-user")
            + _node("c2", "svc-auth")
            + _edge("e1", "c1", "c2", "ext-user->svc-auth:https-login")
            + _edge("e2", "c1", "c2", "ext-user->svc-auth:https-login")
            + _edge("e3", "c1", "c2", "ext-user->svc-auth:other-proto")
        )
    )
    assert "DUPLICATE_FLOW_KEY" in codes
    assert "UNREGISTERED_FLOW" in codes


def test_missing_flow_key_between_known_assets_detected() -> None:
    codes = _codes(
        _wrap(
            _node("c1", "ext-user")
            + _node("c2", "svc-auth")
            + _edge("e1", "c1", "c2", None)
        )
    )
    assert "MISSING_FLOW_KEY" in codes


def test_unplotted_assets_and_flows_are_warnings_not_errors() -> None:
    result = lint_drawio(_wrap(_node("c1", "svc-auth")), ASSETS, FLOWS)
    assert result.ok
    assert any("[UNPLOTTED_ASSET]" in w for w in result.warnings)
    assert any("[UNPLOTTED_FLOW]" in w for w in result.warnings)
