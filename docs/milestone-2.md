# Milestone 2 — Phase 2: Secure Cloud AI Module (Pre-flight Preview, Allowlist Projection, Advisory Queue)

Tài liệu này tổng hợp: (1) 2 điểm polish của Milestone 1C đã hoàn tất trước khi vào Phase 2, (2) kiến trúc Secure Cloud AI trong backend (allowlist projection, guardrail, stateless confirm token, grounding, de-mask trong RAM, advisory queue + RLS), (3) Enterprise ZDR adapter và cấu hình, (4) UI Pre-flight AI Preview + AI Advisory Proposals, (5) mock ZDR server + kịch bản kiểm thử live Chromium, (6) kết quả kiểm thử (pytest, vitest, build, live 31/31 check).

## 1. Hai điểm polish Milestone 1C

| # | Điểm polish | Thay đổi | Test |
| :--- | :--- | :--- | :--- |
| 1 | **Draw.io embed không còn spinner khi dự án chưa có diagram (v0)** | `frontend/src/components/DrawioEmbed.tsx`: khi nhận `init` từ đúng `expectedOrigin`, luôn gửi `{action:"load", xml: initialXmlRef.current ?? ""}` (trước đây bỏ qua khi `initialXml` rỗng nên Draw.io giữ `spin=1` Loading spinner). Vẫn strict-origin và `targetOrigin = expectedOrigin`. | `frontend/src/components/DrawioEmbed.test.tsx` — "sends an empty load action on init when the project has no diagram yet (v0)"; live: `drawio_v0_no_spinner` (iframe có `.geDiagramContainer`, không có spinner/“Loading...” hiển thị; `.geLiveRegion` 1×1 là aria live region ẩn). |
| 2 | **RISK_OWNER đọc Audit Log theo membership trong cùng tenant** | `backend/app/api/routes/audit.py`: `_risk_owner_project_scope(session, user)` = token `project_ids` ∪ các dòng `project_memberships` của `user.subject` (truy vấn trong `rls_session` nên chỉ thấy membership cùng tenant). `GET /audit/events` lọc theo tập project được phép; `?project_id=` ngoài tập → 403. Vẫn chặn cross-tenant và project không được phân quyền. | `backend/tests/test_audit_scope_membership.py` (3 test); live: `risk_owner_audit_membership_scope` (thấy `ai.*` + `project.member_added` của project được cấp membership, không thấy project không được phân quyền; `?project_id=` project lạ → 403). |

## 2. Backend — Secure Cloud AI (`backend/app/ai_gateway/`, `services/ai_service.py`, `api/routes/ai.py`)

### 2.1 Luồng Pre-flight → Confirm → Analyze → Advisory → SAC Review

```text
SAC_LEAD / SAC_ENGINEER
  │  POST /projects/{pid}/ai/preview
  ▼
[1] Policy gate: project.ai_policy == CLOUD_ZDR ? (không → 403 ai_policy_disabled, không gọi projection/provider)
[2] Allowlist projection (RAM): assets/flows → NODE_xx / FLOW_xx + role_enum/zone_enum + data_class/auth_mode/op_type enums
    + boolean exposure_flags + verification_states + has_object_id_param/crosses_trust_boundary
[3] Guardrail quét toàn bộ string trong payload (secret/JWT/URI/IPv4/IPv6/FQDN/email/prompt injection/raw YAML/Vietnamese/non-ASCII/glossary_terms)
    → vi phạm: 422 guardrail_violation + audit ai.preview_rejected (DENIED), không trả payload
[4] payload_sha256 (canonical JSON) + confirm_token HMAC-SHA256 (tenant_id, project_id, actor_sub, payload_sha256, exp ≤ 600s)
    → trả payload + sha + token + guardrail result; mapping NODE_xx/FLOW_xx bị huỷ (chỉ sống trong biến local của request)
  │  POST /projects/{pid}/ai/analyze {confirm_token}
  ▼
[5] Verify token (chữ ký HMAC constant-time, hạn, đúng tenant/project/actor) → sai/hết hạn 400 invalid_confirm_token
[6] Rebuild projection + mapping trong RAM, tính lại sha → khác token 409 payload_changed; quét lại guardrail
[7] Provider: EnterpriseZdrAiAdapter (ZDR bắt buộc, temperature ≤ 0.2, timeout, không retry) — chưa cấu hình 503 ai_provider_unavailable
[8] Parse JSON items → grounding: chỉ giữ item có target_id tồn tại + evidence_flag đúng bằng chứng trong payload + severity hợp lệ + đủ trường; loại trùng; tối đa 50
[9] De-mask NODE_xx/FLOW_xx → asset_key/flow_key trong RAM (kể cả text rationale/recommendation)
[10] Lưu ai_advisory_proposals (PENDING_REVIEW) — dedup theo (project_id, payload_sha256, target_id, title); audit ai.analysis_completed (sha + counts + model)
  │  SAC Accept / Dismiss
  ▼
Accept: tạo finding TM-Design (rule_id AI-ADVISORY, fingerprint SHA-256 64-hex = make_fingerprint(project_id, target_id, "AI-ADVISORY", title)),
        dedup theo fingerprint (đã có → liên kết finding cũ, finding_created=false), link affected assets, audit ai.proposal_accepted
Dismiss: bắt buộc reason (min 1), status DISMISSED, audit ai.proposal_dismissed (không ghi reason vào metadata)
```

### 2.2 Module `app/ai_gateway/`

| Module | Nội dung | Bất biến |
| :--- | :--- | :--- |
| `projection.py` | `build_outbound_projection(assets, flows)` → `ProjectionResult(payload, node_mapping, flow_mapping, payload_sha256)`. Schema `sac_ai_outbound_v1`: `nodes[{node_id, role_enum, zone_enum, exposure_flags}]`, `flows[{flow_id, source_node, target_node, data_class, auth_mode, op_type, has_object_id_param, crosses_trust_boundary, verification_states}]`. | Không đọc free-text (project name, owner_team, selectors, notes, raw evidence, YAML/annotations); giá trị lạ rơi về enum an toàn (`OTHER`); sort theo `asset_key`/`flow_key` để sha ổn định. |
| `guardrail.py` | `scan_payload(payload, glossary_terms)` → danh sách `GuardrailViolation(rule, field, preview)` (preview đã redact). Rule: `SECRET_AWS_ACCESS_KEY`, `SECRET_AWS_SECRET_KEY`, `SECRET_JWT`, `SECRET_API_KEY`, `SECRET_PRIVATE_KEY`, `SECRET_PASSWORD`, `SECRET_BEARER`, `URI`, `IPV4`, `IPV6`, `EMAIL`, `FQDN`, `PROMPT_INJECTION`, `RAW_YAML`, `VIETNAMESE_TEXT`, `NON_ASCII_TEXT`, `GLOSSARY_TERM`. | Chặn ở tầng cuối trước khi payload rời SAC; glossary_terms của dự án (ví dụ tên khách hàng) không bao giờ được gửi đi. |
| `confirm_token.py` | `issue_confirm_token` / `verify_confirm_token` — token `base64url(body).base64url(HMAC-SHA256)`, body `{tenant_id, project_id, actor_sub, payload_sha256, exp}`, TTL clamp 1..600s. | Stateless, không Redis/DB mapping; so sánh chữ ký `hmac.compare_digest`; kiểm tra đủ tenant/project/actor/exp/sha 64-hex. |
| `grounding.py` | `valid_evidence_tokens(payload)` + `ground_items(raw_items, payload)` → `(valid, dropped)`. Token hợp lệ: `zone_enum=…`, `role_enum=…`, `exposure_flags.<key>=true|false`, `auth_mode=…`, `op_type=…`, `data_class=…`, `has_object_id_param=…`, `crosses_trust_boundary=…`, `verification.<field>=…`. | Item hallucinated (target_id lạ, evidence_flag không tồn tại, severity sai, thiếu trường, trùng) bị loại 100%; tối đa 50 item. |
| `masking.py` | `de_mask_items(items, node_mapping, flow_mapping)` thay `NODE_xx`/`FLOW_xx` trong `target_id`, `title`, `rationale`, `recommendation` bằng `asset_key`/`flow_key`. | Mapping chỉ tồn tại trong RAM của request; không ghi DB/audit/log. |
| `prompts.py` | `THREAT_MODELING_SYSTEM_PROMPT` — yêu cầu model chỉ trả JSON `{items:[{target_id,title,severity,evidence_flag,rationale,recommendation}]}`, chỉ dùng token có trong payload. | — |

### 2.3 Adapter & cấu hình

- `app/adapters/ai_zdr.py` — `EnterpriseZdrAiAdapter`: gọi `POST {endpoint}/chat/completions` (OpenAI-compatible / Azure OpenAI ZDR), `Authorization: Bearer`, `response_format={"type":"json_object"}`, `temperature = min(max(req,0), 0.2)`, timeout cứng, không retry; `is_enabled()` yêu cầu `zdr_enabled=True` + đủ endpoint/api_key/model; `health()` không lộ api_key. `httpx.MockTransport` cho phép test không cần mạng.
- `app/adapters/__init__.py` — `build_ai_provider`: `disabled` (mặc định, `DisabledAiAdapter`) hoặc `enterprise_zdr`.
- `app/core/config.py` — `SAC_AI_PROVIDER`, `SAC_AI_ENDPOINT`, `SAC_AI_API_KEY`, `SAC_AI_MODEL`, `SAC_AI_ZDR_ENABLED`, `SAC_AI_TIMEOUT_SECONDS`, `SAC_AI_CONFIRM_TOKEN_SECRET`, `SAC_AI_CONFIRM_TOKEN_TTL_SECONDS`, `SAC_AI_MAX_PROPOSALS`; `ai_confirm_secret` dùng secret riêng nếu có, nếu không suy ra từ `SAC_KMS_LOCAL_KEK_B64` (chỉ dev).
- `deploy/docker-compose.yml`: truyền các biến `SAC_AI_*` vào backend (mặc định `SAC_AI_PROVIDER=disabled`), thêm `extra_hosts: host.docker.internal:host-gateway` để backend gọi mock ZDR trên host khi kiểm thử live.

### 2.4 Model + Migration 0003 + RLS

- Bảng `ai_advisory_proposals`: `proposal_id`, `tenant_id`, `project_id`, `target_id`, `target_kind` (`ASSET|FLOW`), `title`, `severity` (`Critical|High|Medium|Low`), `evidence_flag`, `rationale`, `recommendation`, `status` (`PENDING_REVIEW|ACCEPTED|DISMISSED`), `payload_sha256` (CHECK `^[0-9a-f]{64}$`), `model`, `created_by`, `created_at`, `reviewed_by`, `reviewed_at`, `dismiss_reason`, `finding_id`.
- FK tổ hợp `(tenant_id, project_id) → projects(tenant_id, project_id)` ON DELETE CASCADE; UNIQUE `(project_id, payload_sha256, target_id, title)`.
- `ENABLE` + `FORCE ROW LEVEL SECURITY`; policy `SELECT` cho 5 vai trò đọc theo tenant + project allowlist (`app.allowed_project_ids`), `INSERT`/`UPDATE` chỉ `SAC_LEAD`/`SAC_ENGINEER`; `GRANT SELECT, INSERT, UPDATE` cho `sac_app_user` (không DELETE).
- `backend/alembic/versions/0003_m2_ai_advisory.py` (upgrade/downgrade sạch).

### 2.5 API `/api/v1/projects/{project_id}/ai/*`

| Endpoint | Quyền | Kết quả |
| :--- | :--- | :--- |
| `POST /preview` | SAC_LEAD / SAC_ENGINEER | 200 `{project_id, ai_policy, payload, payload_sha256, confirm_token, expires_in_seconds, guardrail, counts}`; 403 `ai_policy_disabled`; 422 `guardrail_violation` + audit `ai.preview_rejected` (DENIED). |
| `POST /analyze` | SAC_LEAD / SAC_ENGINEER | 200 `{payload_sha256, model, proposals, proposed_count, grounded_count, dropped_count, duplicates_skipped}`; 400 `invalid_confirm_token`; 409 `payload_changed`; 422 `guardrail_violation`; 503 `ai_provider_unavailable`; 502 `ai_provider_error` / `ai_invalid_response`. |
| `GET /proposals` | SAC_LEAD / SAC_ENGINEER | Danh sách proposal (mới nhất trước), lọc `?status=`. |
| `POST /proposals/{id}/accept` | SAC_LEAD / SAC_ENGINEER | Tạo (hoặc liên kết) finding `TM-Design`/`AI-ADVISORY` fingerprint 64-hex; 404; 409 `proposal_already_reviewed`. |
| `POST /proposals/{id}/dismiss` | SAC_LEAD / SAC_ENGINEER | Bắt buộc `reason` (1..1000); status `DISMISSED`; 404; 409. |

- Thứ tự dependency: `_sac` (role check) chạy trước `get_scoped_project` → `PLATFORM_ADMIN`, `SECURITY_AUDITOR`, `RISK_OWNER`, `DEV_INFRA` nhận 403 ở mọi endpoint AI (kể cả khi project không hiển thị với họ); project khác tenant → 404 (RLS ẩn project).
- Mọi endpoint kiểm tra `project.ai_policy == "CLOUD_ZDR"` trước khi làm bất cứ việc gì → project `DISABLED` trả 403 `ai_policy_disabled`, không gọi projection/guardrail/provider.
- Audit chỉ ghi `payload_sha256` + counts + model + proposal_id/finding_id/target_kind/finding_created; không bao giờ ghi payload, mapping, asset_key/flow_key hay nội dung proposal.

## 3. Frontend — AI Advisory (`frontend/src/pages/AiAdvisory.tsx`)

- `src/lib/types.ts`: `AiPreviewResponse`, `AiOutboundPayload`, `AiProposal`, `AiAnalyzeResponse`, `AiAcceptResponse`, `AiDismissResponse`, `AiGuardrailResult`, `AiGuardrailViolation`.
- `src/components/ui/Badge.tsx`: thêm tone `advisory` (dùng token violet `sev-vex` — `--sev-vex-bg/fg/border`, `--advisory: #7c3aed`).
- `src/pages/AiAdvisory.tsx`:
  - Header hiển thị badge `ai_policy: DISABLED|CLOUD_ZDR`; nút **Pre-flight AI Preview** bị disable khi `DISABLED` kèm card khoá giải thích 403 `ai_policy_disabled` (không gọi API nào).
  - **Pre-flight AI Preview** mở `Drawer` (Esc + scroll lock + focus-visible Primary Blue): badge `ai_policy`, `guardrail: PASS` + danh sách checks, counts nodes/flows, `payload_sha256` đầy đủ, JSON projection chính xác trong `<pre>` monospace (`data-testid="ai-preview-json"`), ghi chú confirm token TTL + mapping chỉ trong RAM. Nút **Xác nhận & Phân tích (Cloud AI)** gọi `POST /analyze` với `confirm_token`; 422 hiển thị danh sách vi phạm guardrail (rule/field/preview) và disable nút; 409 tự động tạo lại preview + toast; 503/502 toast lỗi.
  - **AI Advisory Proposals**: bảng với badge violet `AI ADVISORY` trên từng dòng, severity, target_kind/target_id/evidence_flag, trạng thái (`PENDING_REVIEW`/`ACCEPTED`/`DISMISSED` + finding id), model, thời gian; nút **Accept** (tạo finding TM-Design, toast fingerprint) và **Dismiss** (mở Modal bắt buộc nhập lý do False Positive, nút confirm disabled khi rỗng); click dòng mở Drawer chi tiết (rationale, recommendation, payload_sha256, reviewer, dismiss_reason, finding_id).
- `src/components/layout/AppShell.tsx`: menu **AI Advisory** (icon `Sparkles`) chỉ hiển thị với `SAC_LEAD`/`SAC_ENGINEER`.
- `src/App.tsx`: route `#/projects/:pid/ai`; vai trò khác nhận `ForbiddenCard` 403 (không mount trang, không gọi API AI).

## 4. Kiểm thử live (mock ZDR endpoint)

- `scripts/mock_zdr_server.py`: HTTP server stdlib (mặc định `0.0.0.0:18090`), `POST /v1/chat/completions` kiểm tra Bearer, ghi lại request (`/last`, `/reset`, log `/tmp/mock_zdr_requests.jsonl`), sinh items từ payload (2 node + 2 flow + 1 item hallucinated `NODE_99` + 1 item trùng) để chứng minh grounding loại đúng.
- `scripts/verify_2_live.mjs` (Playwright Chromium, 3 phiên Keycloak: `sac-lead`, `sac-riskowner`, `dev-infra`):
  1. Tạo dự án `DISABLED` qua UI → kiểm tra Draw.io v0 không spinner (polish 1) → trang AI khoá + nút disabled → 5 endpoint AI trả 403 `ai_policy_disabled`, mock ZDR nhận 0 request.
  2. Tạo dự án `CLOUD_ZDR` qua UI → seed 4 assets (có sentinel `HDB_CORE_SECRET_TEAM`, FQDN nội bộ) + 2 flows qua API → guardrail 422 với glossary `JWT` → 409 `payload_changed` khi thêm asset sau preview.
  3. UI: mở Pre-flight Preview (JSON chỉ có `NODE_01`/`FLOW_01`, không sentinel/asset_key/flow_key, sha 64-hex, guardrail PASS, scroll lock, Esc mở khoá) → Analyze → toast `4/6 đề xuất grounded · 2 bị loại · 0 trùng` → hàng đợi 4 proposal với badge violet `sev-vex`, không có item hallucinated.
  4. Kiểm tra mock ZDR: `temperature=0.1 ≤ 0.2`, `model=mock-zdr-1`, `response_format=json_object`, payload chỉ có `schema/nodes/flows` + đúng allowlist key, không sentinel/asset_key/flow_key/tiếng Việt.
  5. Accept proposal đầu → toast `Đã tạo finding TM-Design` → Findings Board có đúng 1 finding `AI-ADVISORY`/`TM-Design`, fingerprint 64-hex, target khớp; Dismiss proposal khác với lý do (confirm disabled khi rỗng) → `DISMISSED`; API proposals: 1 ACCEPTED (có finding_id), 1 DISMISSED (có reason), 2 PENDING_REVIEW.
  6. Thêm membership `RISK_OWNER` cho dự án CLOUD_ZDR → RISK_OWNER không thấy menu AI, trang AI 403, Audit Log thấy `ai.preview_generated`, `ai.preview_rejected`, `ai.analysis_completed`, `ai.proposal_accepted`, `ai.proposal_dismissed`, `project.member_added` của project được cấp membership và không thấy project không được phân quyền; metadata audit chỉ chứa whitelist key, không payload/mapping/asset_key/NODE_/FLOW_; 4 endpoint AI + `/audit/events?project_id=<project lạ>` trả 403.
  7. DEV_INFRA: không có menu AI, trang AI 403, preview/proposals 403.
  8. Zero console error, zero page error, zero CSP violation, zero external request, zero failed request, zero HTTP ≥400 trong browser.

## 5. Kết quả kiểm thử

### Backend (pytest)

- `807 passed` (chạy `cd backend && ../.venv/bin/python -m pytest -q` với PostgreSQL test `sac-tm-pg-dev`):
  - 166 test của 1A/1B/1C (gồm 3 test `test_audit_scope_membership.py` cho polish 2).
  - `tests/test_ai_zero_leak_200.py`: **624 passed** — 300 sentinel cases × 2 (projection + guardrail) + 22 regex-only + clean payload; 0% leak.
  - `tests/test_ai_gateway.py`: **17 passed** — policy gate DISABLED 403 trên cả 5 endpoint (provider không được gọi), RBAC negative 4 vai trò, SAC_ENGINEER được phép, khác tenant bị chặn, preview zero-leak + audit metadata, glossary guardrail 422 + audit DENIED, confirm token tamper/expired/wrong actor/wrong project, 409 payload_changed, grounding loại 5/7 item (gồm NODE_99, evidence_flag sai, severity sai, thiếu trường, trùng) + de-mask trong RAM, all-hallucinated → 0 proposal, provider 503/502/502, accept tạo finding TM-Design fingerprint 64-hex + dedup không tạo finding thứ 2, dismiss bắt buộc reason + 409 khi review lại, audit AI không chứa payload/mapping/asset_key, `EnterpriseZdrAiAdapter` contract (temperature clamp 0.2, model, Bearer, ZDR bắt buộc, HTTP 500/timeout → `AiProviderError`, health không lộ key).
  - `tests/test_rls_isolation.py`: `ai_advisory_proposals` nằm trong `ALL_TABLES`, seed row + test cross-tenant SELECT/UPDATE/INSERT bị RLS chặn.

### Frontend (vitest + build)

- `npm run build` (`tsc -b` strict + `vite build`) thành công.
- `npm test`: **7 test files / 37 tests passed** (29 test 1C + 1 test DrawioEmbed empty load + 7 test `src/pages/AiAdvisory.test.tsx`: DISABLED khoá trang không gọi API; queue badge violet + mở preview drawer JSON monospace/sha/guardrail + Esc/scroll lock; analyze gửi confirm_token + toast counts + reload; 422 guardrail hiển thị vi phạm + disable analyze; 409 tự tạo lại preview; Accept tạo finding TM-Design; Dismiss bắt buộc reason).

### Live Chromium

- `node scripts/verify_2_live.mjs`: **31/31 check PASS**, `consoleErrors=0`, `cspViolations=0`, `externalRequests=0`, `failedRequests=0`, `badResponses=0`; report `/tmp/verify_2_report.json`, ảnh `/tmp/verify_2/*.png`.
- Migration `0003_m2_ai_advisory` đã áp dụng trên stack Docker (`alembic current = 0003_m2_ai_advisory (head)`), `/api/v1/ready` 200, `/admin/health` báo `ai: {provider: enterprise_zdr, status: ok, zdr_enabled: true, model: mock-zdr-1}`.

