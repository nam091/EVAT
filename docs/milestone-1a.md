# Milestone 1A — Scaffold + DB + RLS + Auth/RBAC + KMS + Audit + Air-gapped Draw.io

Tài liệu này tổng hợp: (1) DDL 8 bảng canonical + RLS policy, (2) chữ ký 7 Ports, (3) cơ chế bảo mật đã cưỡng chế, (4) kết quả kiểm thử.

## 1. DDL Canonical Schema (Alembic `0001_initial`)

Tất cả bảng đều có `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`. Mọi bảng con đều mang `tenant_id` + `project_id` và FK tổ hợp `(tenant_id, project_id) → projects(tenant_id, project_id)`.

| Bảng | Khóa chính | Cột chính & ràng buộc đáng chú ý |
| :--- | :--- | :--- |
| `projects` | `project_id uuid` | `tenant_id`, `name`, `ai_policy` (`DISABLED`\|`CLOUD_ZDR`), `glossary_terms jsonb` (array), unique `(tenant_id, name)`, unique `(tenant_id, project_id)` |
| `assets` | `asset_id uuid` | `asset_key` CHECK `^[a-z0-9-]+$`, unique `(project_id, asset_key)`, `owner_team`, `zone`, `selectors jsonb`, `exposure_flags jsonb` CHECK chỉ chứa giá trị boolean, `lifecycle_status` (`ACTIVE`\|`PENDING_DECOMMISSION`\|`OBSOLETE`) |
| `flows` | `flow_id uuid` | `flow_key` CHECK `^[a-z0-9-]+->[a-z0-9-]+:[a-z0-9-]+$` + CHECK đầu-cuối khớp `source_asset_key`/`target_asset_key`, FK tổ hợp tới `assets(project_id, asset_key)`, `data_class[]`/\`auth_mode`/`op_type` enum CHECK, 5 cột trạng thái 3 mức (`UNKNOWN`\|`VERIFIED_TRUE`\|`VERIFIED_FALSE`) |
| `diagrams` | `diagram_id uuid` | unique `(project_id, version)`, `dfd_xml_enc bytea` (AES-256-GCM), `dek_wrapped bytea`, `uploaded_by`; trigger append-only (cấm UPDATE/DELETE) |
| `findings` | `finding_id uuid` | `fingerprint` CHECK 64 hex SHA-256, unique `(project_id, fingerprint)`, `jira_tag` (`TM-Design`\|`VA-CVE`), `owner_type` (`APP`\|`INFRA_SIDECAR`\|`SHARED_BASE`), `severity`, `vex_status`, `status` (7 giá trị), `disposition` (4 giá trị; `ACCEPT` bắt buộc có `risk_acceptance_review_date`), `jira_issue_key`, `sac_exploit_notes_enc`, `va_raw_evidence_enc`, `dek_wrapped` |
| `finding_affected_assets` | `(finding_id, asset_id)` | N–N bắt buộc; FK tổ hợp tới `findings(project_id, finding_id)` và `assets(project_id, asset_id)` → không thể gắn finding với asset khác project |
| `assumptions` | `assumption_id uuid` | `assumption`, `impact_if_wrong`, `verifier`, `owner`, `due_date`, `linked_finding_id` (FK cùng project, `ON DELETE SET NULL (linked_finding_id)`), `status` (`OPEN`\|`VERIFIED`\|`REFUTED`\|`CLOSED`) |
| `assessment_snapshots` | `snapshot_id uuid` | `approved_by`, `approved_at`, `review_date`, `frozen_payload_hash` CHECK 64 hex, `frozen_bundle_enc bytea`, `dek_wrapped bytea`, `finding_id`; trigger bất biến (cấm UPDATE/DELETE/TRUNCATE) |

### Hàm RLS & Session context

- `SET LOCAL app.current_tenant_id`, `SET LOCAL app.allowed_project_ids` (`*` cho `SECURITY_AUDITOR`, CSV project UUID cho các vai trò khác), `SET LOCAL app.current_role` — set bằng `set_config(..., true)` tham số hóa trong `app/core/db.py`.
- Hàm helper: `sac_current_tenant()`, `sac_current_role()`, `sac_project_allowed(uuid)`, `sac_jsonb_values_are_boolean(jsonb)`.

### Ma trận RLS Policy (tất cả policy chỉ áp cho `sac_app_user`)

| Bảng | SELECT | INSERT | UPDATE | DELETE |
| :--- | :--- | :--- | :--- | :--- |
| `projects` | Auditor, Risk Owner, SAC, Dev (tenant + project allowlist) | SAC (tenant) | SAC (tenant + allowlist) | — |
| `assets`, `assumptions` | 5 vai trò đọc (tenant + allowlist) | SAC | SAC | SAC |
| `flows` | 5 vai trò đọc | SAC | SAC + Dev (trigger chỉ cho sửa 5 trường verification) | SAC |
| `diagrams` | 5 vai trò đọc | SAC | — (trigger append-only) | — |
| `findings` | 5 vai trò đọc | SAC | SAC; Dev (chỉ status ∈ OPEN/IN_PROGRESS/READY_FOR_RETEST, disposition ≠ ACCEPT); Risk Owner (chỉ disposition = ACCEPT) | — |
| `finding_affected_assets` | 5 vai trò đọc | SAC | — | SAC |
| `assessment_snapshots` | 5 vai trò đọc | **chỉ Risk Owner** | — (trigger bất biến) | — |

`PLATFORM_ADMIN` không xuất hiện trong bất kỳ policy nào → 0 dòng đọc được, mọi ghi bị từ chối.

### Trigger SoD / bất biến

- `trg_findings_guard`: SAC không thể set `disposition=ACCEPT`; Dev chỉ đổi `status` tới `READY_FOR_RETEST`, không đụng notes/evidence/severity/title; Risk Owner chỉ đổi `disposition` + `risk_acceptance_review_date`; `fingerprint`/`project_id`/`tenant_id` bất biến.
- `trg_flows_guard`: Dev chỉ sửa 5 trường verification.
- `trg_diagrams_append_only`, `trg_snapshots_append_only`, `trg_snapshots_no_truncate`: cấm UPDATE/DELETE/TRUNCATE.
- `trg_*_touch`: tự cập nhật `updated_at`.

## 2. Chữ ký 7 Ports (`backend/app/ports/`)

```python
class IDiagramProvider(ABC):
    def embed_config(self, *, project_id: str, diagram_id: str | None = None) -> DiagramEmbedConfig: ...
    def provider_info(self) -> dict: ...

class IKmsProvider(ABC):
    provider_name: str
    def wrap_dek(self, dek: bytes, context: KmsContext) -> bytes: ...
    def unwrap_dek(self, wrapped_dek: bytes, context: KmsContext) -> bytes: ...
    def health(self) -> dict: ...

class IAuditSink(ABC):
    def emit(self, event: AuditEvent) -> None: ...
    def health(self) -> dict: ...
class IAuditLogReader(ABC):
    def read_events(self, *, limit: int = 200, project_id: str | None = None) -> list[dict]: ...

class IIssueTracker(ABC):
    tracker_name: str
    def create_issue(self, draft: IssueDraft) -> IssueRef: ...
    def update_issue(self, issue_key: str, update: IssueUpdate) -> IssueRef: ...
    def get_issue(self, issue_key: str) -> IssueRef: ...
    def health(self) -> dict: ...

class IVaIngestor(ABC):
    ingestor_name: str
    def parse(self, raw: bytes) -> list[VaRecord]: ...

class IAiProvider(ABC):
    provider_name: str
    def is_enabled(self) -> bool: ...
    def complete(self, request: AiRequest) -> AiResponse: ...
    def health(self) -> dict: ...

class IReportExporter(ABC):
    exporter_name: str; content_type: str; file_extension: str
    def export(self, bundle: ReportBundle) -> bytes: ...
```

Adapter đã cài trong 1A: `LocalDevKmsAdapter`, `VaultTransitKmsAdapter`, `AppendOnlyFileSink` (+ `IAuditLogReader`), `SyslogHecAuditSink`, `DrawioOfflineAdapter`, `DisabledAiAdapter`. Các adapter `JiraAdapter`, `CsvVaIngestor`, `Excel6SheetExporter` thuộc Milestone 1B.

## 3. Envelope Encryption & Audit

- **AES-256-GCM envelope**: mỗi dòng 1 DEK 32 byte ngẫu nhiên; DEK được bọc bởi KEK qua `IKmsProvider`; AAD = `sac-tm:v1:{table}:{column}:{tenant_id}:{project_id}:{row_id}` → chống hoán đổi ciphertext giữa các dòng/tenant.
- 4 trường được mã hóa: `diagrams.dfd_xml_enc`, `findings.sac_exploit_notes_enc`, `findings.va_raw_evidence_enc`, `assessment_snapshots.frozen_bundle_enc`. Metadata chuẩn hóa vẫn ở dạng cột SQL thường.
- `PLATFORM_ADMIN` bị từ chối `kms:Decrypt` ở cả `LocalDevKmsAdapter` lẫn `VaultTransitKmsAdapter`; policy Vault mẫu tại `deploy/vault/transit-policy.hcl`.
- **Audit**: `AppendOnlyFileSink` (JSONL + hash chain SHA-256, `O_APPEND`, `fsync`) và `SyslogHecAuditSink` (HEC/SIEM). Metadata được lọc bỏ khóa payload thô (`dfd_xml`, `sac_exploit_notes`, `va_raw_evidence`, `raw_yaml`, `annotations`, `password`, `token`…).
- Sự kiện audit: `auth.login`, `rbac.denied`, `project.created/updated`, `asset.created/updated`, `flow.created/updated/verification_answered`, `diagram.uploaded`, `finding.created/status_changed/disposition_changed`, `risk_acceptance.approved`, `snapshot.created`.

## 4. RBAC 5 vai trò (Keycloak OIDC)

- Xác thực JWT RS256/ES256 qua JWKS (`KeycloakJwtVerifier`), kiểm tra `iss`, `aud`, `exp`, `kid`; claims bắt buộc `tenant_id`, `realm_access.roles`, `project_ids`.
- Ánh xạ 5 nhóm vai trò: `PLATFORM_ADMIN`, `SECURITY_AUDITOR`, `RISK_OWNER`, `SAC` (`SAC_LEAD`/`SAC_ENGINEER`), `DEV_INFRA`. Token mang vai trò từ >1 nhóm bị từ chối (strict SoD).
- `deploy/keycloak-realm.json`: realm `sac-tm`, client public PKCE S256 `sac-tm-frontend`, audience mapper `sac-tm-backend`, mapper `tenant_id` + `project_ids`, 6 user demo (mật khẩu `Demo@12345`, chỉ dùng dev).

## 5. Air-gapped Draw.io

- `drawio-offline` (`jgraph/drawio:33.0.9`) chỉ gắn network `drawio-internal` (`internal: true`), không publish port.
- `frontend/nginx.conf` reverse-proxy `/drawio/` → `http://drawio-offline:8080/` cùng origin và gắn đúng CSP bắt buộc; app shell CSP `script-src 'self'`, `connect-src 'self'`, `frame-src 'self'`.
- `deploy/drawio/PreConfig.js` tắt cloud storage/AI/webfonts/service worker, đặt `urlParams['offline'] = '1'`, `EXPORT_URL = null`.
- `frontend/src/lib/drawio.ts`: `DRAWIO_EMBED_PARAMS = "embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1"`, kiểm tra `event.origin === expectedOrigin` trước khi đọc XML.

## 6. Frontend foundation (theo mục 4.7)

- Tailwind CSS v4 + `@tailwindcss/vite` 4.1.8, tokens trong `frontend/src/styles/theme.css` (`@theme` + CSS variables Light/Dark, `@custom-variant dark`).
- `frontend/src/stores/theme.ts` (zustand): lưu `localStorage["vaa.theme"]` (`light`/`dark`/`system`), theo dõi `prefers-color-scheme`, đồng bộ class `.dark` trên `<html>` ngay khi module khởi tạo (bundle ngoài, không inline script).
- Font `@fontsource-variable/inter` đóng gói cục bộ; `lucide-react` `strokeWidth={1.75}`; quy tắc `.word-page` luôn nền trắng chữ đen, `.dark .sidebar-logo` đảo trắng, `.drawio-frame` nền trắng.

## 7. Kết quả kiểm thử Milestone 1A

### 7.1. Automated tests — `94 passed` (`pytest`, PostgreSQL 16 thật, `sac_app_user` không SUPERUSER/BYPASSRLS)

| File test | Số test | Nội dung chính |
| :--- | ---: | :--- |
| `test_ports_contract.py` | 13 | 7 ports là abstract đúng chữ ký; adapter implements port; `app/ports`, `app/engines`, `app/ai_gateway` không import adapter/API; `DisabledAiAdapter` từ chối mọi call; `DrawioOfflineAdapter` đúng embed params |
| `test_rls_isolation.py` | 16 | Role DB không SUPERUSER/BYPASSRLS; 8/8 bảng ENABLE + FORCE RLS; policy không cấp `PLATFORM_ADMIN`; cross-tenant SELECT/INSERT/UPDATE/DELETE bị chặn khi **bỏ qua hoàn toàn filter ở API**; `PLATFORM_ADMIN` đọc 0 dòng cả 8 bảng; Auditor read-only; Dev không `CLOSED`; SAC không `ACCEPT`; chỉ Risk Owner được accept + snapshot; snapshot/diagram bất biến kể cả superuser; FK tổ hợp chặn lệch tenant |
| `test_schema_integrity.py` | 5 | Regex `asset_key`/`flow_key`, trùng khóa, `exposure_flags` chỉ boolean, enum 3 trạng thái, FK đầu-cuối flow, fingerprint SHA-256 unique/project, `ACCEPT` phải có review date, assumption cùng project |
| `test_rbac_negative.py` | 24 | Platform Admin 403 mọi endpoint dữ liệu (200 `/admin/*`); SAC Lead/Engineer gọi Risk Acceptance → 403; Dev chuyển `CLOSED` → 403 (tối đa `READY_FOR_RETEST`); response DEV/Risk Owner **không có** `sac_exploit_notes`/`va_raw_evidence`; Risk Owner duy nhất duyệt được + sinh snapshot bất biến; Auditor chỉ đọc; token sai/hết hạn/ambiguous SoD → 401; cross-tenant qua API bị RLS chặn; audit log lọc theo tenant/project; `rbac.denied` được ghi audit |
| `test_envelope_encryption.py` | 13 | Local KMS wrap/unwrap + AAD binding + từ chối `PLATFORM_ADMIN`; cipher randomized, chống tamper/hoán đổi ciphertext; Vault Transit adapter (MockTransport) + 403 → `KmsAccessDenied`; policy Vault; đọc thẳng SQL `diagrams`/`findings`/`assessment_snapshots` chứng minh ciphertext không chứa plaintext; API round-trip đúng |
| `test_audit_sink.py` | 5 | Append-only + hash chain + restart nối tiếp + phát hiện tamper; sanitize metadata; HEC sink; full API flow sinh đủ `auth.login`, `diagram.uploaded`, `finding.created`, `finding.status_changed`, `risk_acceptance.approved`, `snapshot.created` và **không chứa raw XML/notes/evidence** |
| `test_oidc_auth.py` | 5 | Verify RS256 qua JWKS, claims `tenant_id`/`project_ids`/`realm_access.roles`; từ chối expired/wrong iss/aud/key/kid/alg; strict SoD; JWKS cache + refresh khi `kid` lạ |
| `test_airgap_compose.py` | 9 | `drawio-offline` chỉ ở network `internal: true`, không port, chỉ share với frontend; CSP bắt buộc trong nginx; PreConfig tắt cloud/AI/webfonts + `offline=1`; `DRAWIO_EMBED_PARAMS` + strict `event.origin`; `index.html` không inline script; Keycloak realm 5 nhóm vai trò + PKCE + audience/tenant/project mappers; `docker compose config` hợp lệ |
| `test_frontend_theme.py` | 5 | Tailwind v4.1.8 + `@tailwindcss/vite` 4.1.8, không UI library cấm; token Light/Dark đúng bảng màu mục 4.7; `.word-page`, `.sidebar-logo`, `.drawio-frame`; `vaa.theme` + `prefers-color-scheme` + `.dark`; font Inter đóng gói cục bộ, không CDN; lucide `strokeWidth={1.75}` |

### 7.2. Kiểm chứng live stack (Docker Compose, PostgreSQL 16 + Keycloak 26.0.8 + Draw.io 33.0.9)

- `GET /drawio/?embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1` qua reverse proxy → `200`, header CSP đúng chuỗi bắt buộc, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
- Container `drawio-offline`: chỉ gắn network `sac-tm-platform_drawio-internal` (`internal=true`), không port publish; `wget http://example.com` và `https://1.1.1.1` đều thất bại (không có default route); `PreConfig.js` đã mount.
- Headless Chromium: nhúng iframe Draw.io trong app shell → nhận `{"event":"init"}` từ đúng origin `http://127.0.0.1:18080`; **0 request ra domain ngoài**, 0 lỗi console, 0 vi phạm CSP.
- Keycloak import realm `sac-tm` thành công; token thật cho 5 vai trò có `aud=sac-tm-backend`, `tenant_id`, `project_ids`; backend verify qua JWKS nội bộ `http://keycloak:8080/...`: `/auth/me` 200 đúng vai trò; `sac-admin` → `/admin/health` 200, `/projects` 403; SAC/Dev/Risk/Auditor → `/projects` 200, `/admin/health` 403; Auditor + Risk Owner → `/audit/events` 200; không token → 401.
- Theme (mục 4.7) trên Chromium: System → Light → Dark lưu `localStorage["vaa.theme"]`, class `.dark` trên `<html>`, nền `#0f172a`, reload giữ Dark; `.word-page` vẫn nền `#ffffff` chữ `#111827`; `.sidebar-logo` filter `brightness(0) invert(1)`; Draw.io vẫn init bình thường trong Dark Mode.
- Frontend `npm run build` (tsc + vite) thành công; `collect_k8s_sanitized.sh` giữ nguyên checksum bản v1.1.

### 7.3. Lỗ hổng thực tế đã phát hiện & vá trong quá trình test

- Test cross-tenant với token bị cấu hình sai `project_ids` (tenant A trỏ tới project tenant B) ban đầu **ghi được asset** vì policy chỉ kiểm `tenant_id` của dòng mới. Đã vá bằng FK tổ hợp `(tenant_id, project_id) → projects(tenant_id, project_id)` trên cả 7 bảng con + kiểm tra project visible (`get_scoped_project`) ở API → trả 404, không tạo bản ghi.
- `INSERT ... RETURNING` khi tạo project bị policy SELECT lọc (project mới chưa có trong allowlist) → chuyển sang Core INSERT không RETURNING.
