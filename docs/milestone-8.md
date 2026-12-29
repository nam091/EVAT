# Milestone 8 — Evidence-based Verification & Residual Risk (v4.6.0, Nhịp 1/2)

> Nền tảng: SAC v4.5.1 (Milestone 7). Phạm vi v4.6.0: feature flag `SAC_ENABLE_CLOUD_IAC` mặc định `false`, bảng overlay `finding_verifications` + migration `0011_finding_verifications` + RLS **21/21** bảng, engine rủi ro tồn dư tất định dùng chung cho VA/Network/AD/Cloud/K8S, API xác minh bằng chứng, UI `Xác minh bằng chứng & Rủi ro tồn dư`, xuất Word/Excel thể hiện 3 lớp rủi ro, version `v4.6.0 · Air-gapped`.

## 1. Feature flag `SAC_ENABLE_CLOUD_IAC`

- **Backend**: `backend/app/core/config.py` thêm `enable_cloud_iac: bool = False` (Pydantic Settings env prefix `SAC_` → đọc `SAC_ENABLE_CLOUD_IAC`).
- **Endpoint cấu hình**: `GET /api/v1/config` và alias `GET /api/v1/capabilities` trả:
  - `version: "v4.6.0"`, `air_gapped: true`
  - `enable_cloud_iac: false|true`
  - `features: { enable_cloud_iac, evidence_verification, residual_risk_engine, three_layer_reports }`
  - `rbac_roles: ["DEV_INFRA", "VA_ENGINEER", "VA_LEAD"]`
- **Auth**: `GET /api/v1/auth/me` bổ sung top-level `features.enable_cloud_iac` (không đổi cấu trúc `permissions` để giữ tương thích RBAC tests).
- **Frontend**:
  - `DiagramStudio` đọc `me.features.enable_cloud_iac`; mặc định false ẩn nút `mode-cloud` (`Cloud / IaC`) khỏi `DiagramStudioHeader`, ẩn option `cloud` khỏi `FocusModePill`, ẩn section `Nạp Terraform JSON` khỏi `InspectorIngestTab`/`DiagramInspector`.
  - 5 mode còn lại giữ nguyên: Vẽ sơ đồ, Xem trực quan, Mô phỏng, Identity / AD, Network / LAN-WAN.
  - Nếu state/URL mode `cloud` xuất hiện khi flag false, `DiagramStudio` fallback sạch về `draw`; `handleModeChange("cloud")` bị chặn về `draw`, không crash console.
  - Không xóa code Cloud/IaC, migration 0009, bảng `cloud_resources`/`cloud_relations` hay test M6; khi bật `SAC_ENABLE_CLOUD_IAC=true`, `phase7_cloud_verify.mjs` **27/27** xanh.
- **Deploy**: `deploy/docker-compose.yml` truyền `SAC_ENABLE_CLOUD_IAC: ${SAC_ENABLE_CLOUD_IAC:-false}`; `deploy/.env` mặc định `SAC_ENABLE_CLOUD_IAC=false`.

## 2. Migration 0011 + RLS 21/21

- **File**: `backend/alembic/versions/0011_finding_verifications.py` (revision `0011_finding_verifications`, down_revision `0010_network_lan_wan_graph`).
- **Bảng `finding_verifications`**:
  - PK `id uuid DEFAULT gen_random_uuid()`.
  - `tenant_id text NOT NULL`, `project_id uuid NOT NULL`, composite FK `(tenant_id, project_id) → projects(tenant_id, project_id) ON DELETE CASCADE`.
  - `source_domain` ∈ `VA | NETWORK | AD | CLOUD | K8S`.
  - `finding_ref_id text NOT NULL` (VA finding UUID/fingerprint/CVE/rule; hoặc deterministic finding ref của Network/AD/Cloud/K8S).
  - `original_severity` ∈ `CRITICAL | HIGH | MEDIUM | LOW | INFO` (không ghi đè severity gốc của finding).
  - `verification_status` ∈ `UNVERIFIED | CONFIRMED | MITIGATED_BY_CONTROL | FALSE_POSITIVE | NOT_APPLICABLE` (không dùng nhãn `SAFE`).
  - `compensating_control_type` nullable ∈ `PERIMETER_FIREWALL | WAF | K8S_NETWORK_POLICY | MTLS_AUTH | INTERNAL_ONLY | SEGMENTATION | OTHER`.
  - `evidence_note text NOT NULL DEFAULT ''`, `evidence_ref text`.
  - `residual_severity` ∈ 5 mức severity; `effective_exposure` ∈ `PUBLIC | FILTERED_INTERNAL | INTERNAL | ISOLATED | NOT_APPLICABLE`.
  - `lateral_movement_warning boolean NOT NULL DEFAULT false`.
  - `verified_by text`, `verified_at timestamptz`, `created_at`/`updated_at timestamptz` + trigger `sac_touch_updated_at()`.
  - Unique `(project_id, source_domain, finding_ref_id)` → upsert theo finding.
  - Check DB-level: `MITIGATED_BY_CONTROL` bắt buộc `compensating_control_type` + `evidence_note` non-empty; `FALSE_POSITIVE` bắt buộc `evidence_note` non-empty.
  - Index: `(tenant_id, project_id)`, `(project_id, source_domain)`, `(project_id, verification_status)`, `(project_id, residual_severity)`.
- **RLS**: `ENABLE + FORCE ROW LEVEL SECURITY`; policies `finding_verifications_select/insert/update/delete` cho `sac_app_user`:
  - `VA_LEAD`, `VA_ENGINEER`: SELECT/INSERT/UPDATE/DELETE trong tenant + project allowlist.
  - `DEV_INFRA`: chỉ SELECT (ghi bị chặn ở DB, API trả 403).
  - `PLATFORM_ADMIN`: không có policy → 0 dòng, ghi bị từ chối.
- **Tổng RLS**: **21/21** bảng dữ liệu dự án (trước đó 20/20).
- **Model**: `backend/app/models/verification.py` (`FindingVerification`, constants), export trong `backend/app/models/__init__.py`.

## 3. Engine rủi ro tồn dư tất định

- **File**: `backend/app/engines/verification_engine.py` (thuần, không random/time/env/project name; deterministic 100%).
- **Hàm công khai**: `validate_verification_payload`, `is_privileged_or_critical_lateral`, `derive_effective_exposure`, `compute_residual_severity`, `compute_verification_outcome` (alias `compute_residual_risk`, `evaluate_verification`).
- **Quy tắc**:

| verification_status | original_severity | residual_severity | effective_exposure |
|---|---|---|---|
| `UNVERIFIED` / `CONFIRMED` | giữ nguyên | giữ nguyên | exposure gốc/context; mặc định theo domain (`AD` → `INTERNAL`, `K8S` → `FILTERED_INTERNAL`, còn lại `PUBLIC`) |
| `FALSE_POSITIVE` / `NOT_APPLICABLE` | giữ nguyên | `INFO` | `NOT_APPLICABLE` |
| `MITIGATED_BY_CONTROL` — strong isolation (`INTERNAL_ONLY`, `SEGMENTATION`, `K8S_NETWORK_POLICY`, `MTLS_AUTH`) | giữ nguyên | hạ **2 bậc**; nếu `lateral_movement_warning=true` chỉ hạ **1 bậc** | `INTERNAL_ONLY` → `INTERNAL`; `SEGMENTATION`/`K8S_NETWORK_POLICY` → `ISOLATED`; `MTLS_AUTH` → `FILTERED_INTERNAL` |
| `MITIGATED_BY_CONTROL` — perimeter/other (`PERIMETER_FIREWALL`, `WAF`, `OTHER`) | giữ nguyên | hạ **1 bậc**; nếu `lateral_movement_warning=true` hạ **0 bậc** | `PERIMETER_FIREWALL`/`WAF` → `FILTERED_INTERNAL`; `OTHER` → `INTERNAL` |

- Thang severity: `INFO < LOW < MEDIUM < HIGH < CRITICAL`; không hạ dưới `INFO`.
- `lateral_movement_warning=true` khi `verification_status=MITIGATED_BY_CONTROL` và finding có tín hiệu đặc quyền cao/khai thác nội bộ: `privileged`, `any_any`, `dcsync`, `cleartext_secret`, `critical_cve` (CVE critical), hoặc token tương ứng trong title/rule/evidence; có thể truyền tường minh qua `finding_context`.
- **Validation 422** (Pydantic + engine + DB check):
  - `MITIGATED_BY_CONTROL`: bắt buộc `evidence_note` non-empty và `compensating_control_type` hợp lệ.
  - `FALSE_POSITIVE`: bắt buộc `evidence_note` non-empty.
  - Enum không hợp lệ / `finding_ref_id` rỗng → 422; không ghi DB khi lỗi.
- **Context VA tự động**: service đọc `Finding` theo `finding_id`/fingerprint/rule_id để lấy title, rule, evidence, `va_metadata`, `cve_id`, `is_cve`; request có thể bổ sung/override `finding_context`.

## 4. API xác minh bằng chứng

- Router: `backend/app/api/routes/verifications.py` (prefix `/projects/{project_id}`), service `backend/app/services/verification_service.py`, schema `backend/app/schemas/verification.py`.
- Endpoints:
  - `GET /api/v1/projects/{pid}/verifications?source_domain=&verification_status=&residual_severity=`
  - `GET /api/v1/projects/{pid}/verifications/summary`
  - `POST /api/v1/projects/{pid}/verifications` — upsert theo `(source_domain, finding_ref_id)`; tạo mới `201`, cập nhật `200`.
  - `GET /api/v1/projects/{pid}/verifications/{verification_id}`
  - `PATCH` / `PUT /api/v1/projects/{pid}/verifications/{verification_id}` — cập nhật từng phần, merge với bản ghi hiện có rồi tính lại residual.
  - `DELETE /api/v1/projects/{pid}/verifications/{verification_id}` — `204`.
  - `GET /api/v1/projects/{pid}/verifications/by-ref/{source_domain}/{finding_ref_id}`
  - Alias tiện dụng: `GET /api/v1/projects/{pid}/findings/{finding_ref_id}/verification?source_domain=VA`.
- Response gồm `id` + alias `verification_id`, `tenant_id`, `project_id`, `source_domain`, `finding_ref_id`, `original_severity`, `verification_status`, `compensating_control_type`, `evidence_note`, `evidence_ref`, `residual_severity`, `effective_exposure`, `lateral_movement_warning`, `verified_by`, `verified_at`, `created_at`, `updated_at`.
- **RBAC**: `VA_LEAD`/`VA_ENGINEER` đọc + ghi; `DEV_INFRA` chỉ đọc (POST/PATCH/PUT/DELETE → 403); `PLATFORM_ADMIN` → 403. Project scope + RLS chặn cross-tenant (404/0 dòng).
- **Audit**: `verification.recorded` (metadata action created/updated, severity gốc/tồn dư, exposure, control, lateral warning), `verification.deleted`.
- **Summary**: tổng overlay, `by_status`, `by_source_domain`, `by_residual_severity`, `by_effective_exposure`, `lateral_movement_warnings`.

## 5. UI xác minh bằng chứng

- Route mới `#/projects/:pid/verifications`, nav sidebar `Xác minh bằng chứng` (nhóm Đánh giá, mọi vai trò đọc).
- `frontend/src/pages/VerificationsPage.tsx`:
  - 4 thẻ tổng quan: tổng overlay, đã xác nhận/giảm thiểu, dương tính giả/không áp dụng, cảnh báo lateral movement.
  - Form `Ghi xác minh mới` / `Sửa xác minh`: `source_domain`, `finding_ref_id` + chọn nhanh finding VA, `original_severity`, `verification_status`, `compensating_control_type`, `evidence_note`, `evidence_ref`, checkbox tín hiệu privileged/lateral.
  - Validate phía client trước khi gọi API; hiển thị lỗi server 422; toast thành công/thất bại.
  - Bảng 3 lớp: Nguồn/Finding → Lớp 1 severity gốc → Lớp 2 verification status + control + evidence → Lớp 3 residual severity + effective exposure + badge `⚠ Lateral movement warning`; nút Sửa/Xóa cho writer.
  - `DEV_INFRA` chỉ thấy bảng + ghi chú read-only; ẩn form/actions.
  - `data-testid` chính: `verifications-page`, `verification-form`, `verification-submit`, `verifications-table`, `verification-row-*`, `verification-residual-*`, `verification-lateral-*`, `verification-error`.

## 6. Xuất Word & Excel 3 lớp rủi ro

- **ReportBundle**: thêm `verifications` (list dict serialize từ `finding_verifications`).
- **Report service**: nạp overlay theo project; gắn overlay vào finding row VA/Compliance (khớp `finding_id`, `fingerprint`, hoặc `rule_id`/CVE) với các trường `original_severity`, `verification_status`, `compensating_control_type`, `residual_severity`, `effective_exposure`, `lateral_movement_warning`, `evidence_note`, `evidence_ref`, `verified_by`, `verified_at`; preview bổ sung `verifications` + `verification_summary`.
- **Word exporter**:
  - Bảng VA-CVE (APP/INFRA_SIDECAR/SHARED_BASE) và Compliance thêm 10 cột lớp xác minh (`original_severity` → `verification_status`/`compensating_control_type`/`evidence_note`/`evidence_ref` → `residual_severity`/`effective_exposure`/`lateral_movement_warning`, `verified_by`, `verified_at`).
  - Khi có overlay, thêm mục **10. Xác minh bằng chứng & Rủi ro tồn dư (3 lớp)** với bảng đầy đủ theo `source_domain` (VA/Network/AD/Cloud/K8S).
  - Không bao giờ chứa SAC Exploit Notes/VA Raw Evidence.
- **Excel exporter**:
  - Sheet `03_Correlated_VA_Findings` giữ nguyên 12 cột cũ và nối thêm 10 cột 3 lớp (không phá vỡ test cũ).
  - Khi có overlay, thêm sheet `07_Verification_Residual_Risk` (Source Domain, Finding Ref, Original Severity, Verification Status, Compensating Control, Evidence Note, Evidence Ref, Residual Severity, Effective Exposure, Lateral Movement Warning, Verified By, Verified At), tô màu residual severity.
  - Khi không có overlay, workbook vẫn 6 sheet như cũ (tương thích ngược).
- **Word preview UI** (`KpiDashboard`): bảng VA/Compliance hiển thị thêm cột original/verification/control/residual/exposure/evidence; thêm section 10 `word-section-10` khi có overlay.

## 7. Kiểm chứng

- **Backend**: `954 passed` (948 v4.5.1 + 6 test mới `backend/tests/test_verification_overlay.py`), 1 warning; RLS isolation **18 passed** với `ALL_TABLES` **21** bảng; migration test tự chạy `0011_finding_verifications`.
- **Frontend**: **201 passed / 46 files** (195 + 6 test mới: `VerificationsPage.test.tsx` 3, `CloudFeatureFlag.test.tsx` 3); `npm run typecheck` pass; `npm run build` pass.
- **Anti-hardcode**: `phase8_anti_hardcode_scan.py` **0 violation / 324 files** (`backend/app` + `frontend/src`).
- **Live v4.6.0** (`scripts/verify_5_verification_live.mjs`): **24/24 checks** — flag false mặc định, Cloud/IaC ẩn khỏi DiagramStudio (còn 5 mode), UI ghi overlay SEGMENTATION 3 lớp, validation 422, engine lateral warning (WAF + critical CVE → residual CRITICAL, FILTERED_INTERNAL), Word preview/Word export/Excel 7 sheet, section 10 UI, VA_ENGINEER ghi được, DEV_INFRA read-only + POST 403, PLATFORM_ADMIN 403, audit `verification.recorded`/`verification.deleted`, 0 console/page/CSP/external/failed/HTTP lỗi.
- **Hồi quy live**:
  - `scripts/verify_4_live.mjs`: **36/36** (sidebar `v4.6.0 · Air-gapped`).
  - `scripts/verify_3_live.mjs`: **74/74** (nav có `Xác minh bằng chứng`).
  - `scripts/verify_ingest_jobs_live.mjs`: **27/27**.
  - `benchmarks/scripts/phase8_network_verify.mjs`: **29/29**.
  - `benchmarks/scripts/phase6_ad_verify.mjs`: **28/28**.
  - `benchmarks/scripts/phase5_elk_topology_verify.mjs`: **46 checks**.
  - `benchmarks/scripts/phase7_cloud_verify.mjs`: **27/27** khi bật tạm `SAC_ENABLE_CLOUD_IAC=true`; sau đó đã khôi phục `false` và xác nhận `/api/v1/config` trả `false`.
- **Live DB**: Alembic head `0011_finding_verifications`; `pg_class` xác nhận **21/21** bảng có `ENABLE + FORCE ROW LEVEL SECURITY`.
- **Demo preview**: project `SAC v4.6.0 Demo xác minh bằng chứng` có 2 overlay VA (HIGH → LOW/ISOLATED; CRITICAL + lateral warning → CRITICAL/FILTERED_INTERNAL), dùng cho URL preview.

## 8. Ghi chú vận hành

- **Preview/public test**: frontend bind `0.0.0.0:18080` (`SAC_HTTP_BIND=0.0.0.0`) để truy cập qua Tailscale; frontend nginx proxy same-origin `/realms/` + `/resources/` tới Keycloak và build với `VITE_KEYCLOAK_ISSUER=/realms/sac-tm` (Dockerfile ARG), nên đăng nhập hoạt động cả qua `http://localhost:18080` lẫn reverse proxy/Cloudflare quick tunnel. Keycloak client `sac-tm-frontend` được thêm redirect/web origin của tunnel đang dùng; tunnel là quick tunnel tạm thời, không thay thế triển khai production.
- Bật lại Cloud/IaC: đặt `SAC_ENABLE_CLOUD_IAC=true` trong `deploy/.env`, `docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d backend`; frontend lấy flag từ `/auth/me`.
- Rollback migration: `alembic downgrade 0010_network_lan_wan_graph` (xóa bảng `finding_verifications`).
- Giữ nguyên: Air-gapped 100% (không CDN/worker/eval/external request), Zero-leak AI, Flat Slate + Blue Light/Dark, Draw.io offline, `elkjs` bundled offline, RBAC 4 vai trò, `sac_append_only_guard`.
