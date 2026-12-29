# Milestone 1C — Frontend React + Air-gapped Draw.io Embed + Design System 4.7 + Backend Hardening

Tài liệu này tổng hợp: (1) 3 điểm hardening backend bổ sung sau 1B, (2) kiến trúc frontend React/TypeScript không dùng UI library, (3) design system theo mục 4.7 (theme Light/Dark/System + 3 vùng dark-mode đặc biệt), (4) nhúng Draw.io offline an toàn qua `postMessage` strict-origin, (5) ma trận RBAC/masking trên UI, (6) kết quả kiểm thử (pytest, vitest, build, live Chromium với 5 vai trò Keycloak).

## 1. Backend hardening (3 điểm)

| # | Điểm hardening | Thay đổi | Test |
| :--- | :--- | :--- | :--- |
| 1 | **Jira webhook token bound theo `tenant_id` + RLS `DEV_INFRA`** | `SAC_JIRA_WEBHOOK_TENANT_SECRETS` (`tenant-a:secret-a,tenant-b:secret-b`) trong `core/config.py`; `parse_tenant_webhook_secrets` + `resolve_webhook_secret` trong `services/jira_service.py` (map theo tenant thắng thế; secret global chỉ là fallback khi map rỗng). `api/routes/jira_webhook.py`: token phải khớp đúng tenant của payload (401 `tenant_token_mismatch` nếu tenant không có trong map, `invalid_webhook_token` nếu sai; 503 nếu chưa cấu hình), so sánh constant-time, audit `jira.webhook_rejected` outcome `DENIED`. Handler chạy trong `rls_session(tenant_id=payload.tenant_id, role="DEV_INFRA", project_scope=str(payload.project_id), subject="jira-webhook")` để trigger `sac_findings_guard` + RLS `findings_update_dev` chặn `CLOSED`/`ACCEPT` ở tầng PostgreSQL. `handle_jira_webhook` lọc `Finding.tenant_id == payload.tenant_id` và từ chối finding đã `disposition == "ACCEPT"` (`finding_risk_accepted`). | `test_hardening_backend.py::test_webhook_token_is_bound_to_tenant_and_blocks_cross_tenant_updates`, `test_webhook_runs_under_dev_infra_rls_session`, `test_db_trigger_blocks_closed_accept_and_title_under_dev_infra_session`, `test_webhook_refuses_risk_accepted_finding` |
| 2 | **`last_k8s_analysis` chỉ chứa cờ boolean + metadata cấu trúc đã chuẩn hóa** | `services/ingestion_service.py`: `sanitize_k8s_analysis(k8s_result)` whitelist-only (workloads: `kind/name/namespace/service_account/asset_key/services/ingress_hosts/containers{name,image_repo,is_sidecar}/exposure_flags` chỉ các key trong `EXPOSURE_FLAG_KEYS` dạng bool/`netpol_details` bool; ingresses: `ingress_name/asset_key/is_public_ingress/has_custom_nginx_snippet/hosts/backend_services`; `shared_base_repos`; `rbac_findings`: `asset_key/workload/service_account/binding/role_ref/severity/reasons`). Không lưu raw YAML/annotation/`proxy_set_header`/chuỗi tự do chưa mã hóa vào DB. | `test_hardening_backend.py::test_last_k8s_analysis_is_sanitized_whitelist_only` |
| 3 | **Audit membership + membership không ghi đè JWT role** | `api/routes/projects.py`: `create_project` audit thêm `project.member_added` (resource_type `project_membership`, resource_id `user.subject`, metadata `{member_role, creator: True}`) bên cạnh `project.created`; `POST/DELETE /projects/{pid}/members` đã audit `project.member_added`/`project.member_removed`. Membership chỉ mở rộng `app.allowed_project_ids` đúng `project_id` đó trong `rls_session`; role hiệu lực luôn lấy từ JWT (không có cột/claim nào cho phép membership nâng role). | `test_hardening_backend.py::test_membership_audit_events_and_role_never_overridden` |

## 2. Frontend React (không UI library)

- **Stack**: React 18 + TypeScript strict (`noUnusedLocals`, `noUnusedParameters`) + Vite 6 + Tailwind CSS v4 (`@tailwindcss/vite` 4.1.8) + `@fontsource-variable/inter` (self-hosted, không CDN) + `lucide-react` (`strokeWidth={1.75}`) + Zustand. **Không** Ant Design / MUI / shadcn / Chakra / Radix themes.
- **Cấu trúc**:
  - `src/lib/`: `api.ts` (`apiFetch`, `apiDownload`, `ApiError`, `setApiAuth`), `auth.ts` (OIDC Authorization Code + PKCE S256: `beginLogin`, `completeLogin`, `refreshTokens`, token lưu `sessionStorage`), `drawio.ts` (embed params + strict origin guard), `router.ts` (hash router), `format.ts`, `types.ts`.
  - `src/stores/`: `auth.ts` (Zustand: `init/login/logout/refreshMe`, gắn token provider cho `apiFetch`, 401 → logout), `project.ts` (`vaa.project` localStorage, `loadProjects/selectProject/createProject`), `theme.ts` (`vaa.theme` + `prefers-color-scheme` + `.dark` trên `<html>`, không inline script), `toast.ts`.
  - `src/components/ui/`: primitives nội bộ `Button`, `Card` (`CardHeader/CardBody`), `Badge`, `DataTable` (generic, mono/numeric, checkbox selection), `Modal`, `Drawer`, `Tabs`, `Select`, `Toast` (`ToastViewport`). `Modal`/`Drawer` hỗ trợ Esc, scroll lock, focus-visible ring Primary Blue; listener dùng ref `onCloseRef` để không bị thay đổi identity mỗi render.
  - `src/components/`: `MaskedTabs` (lọc tab theo permission, tab không đủ quyền bị xoá khỏi DOM), `DrawioEmbed`, `SeverityBadge`, `StatusBadge`, `OwnerTypeBadge`, `JsonBlock`, `layout/AppShell`.
  - `src/pages/`: `LoginPage`, `ProjectsPage`, `DiagramStudio`, `ComodelingQA`, `FindingsBoard`, `UnmappedQueue`, `RiskOwnerSignoff`, `ProjectMembers`, `AdminHealth`, `AuditLogPage`.
- **Auth & Navigation Shell**: `App.tsx` là auth gate (`loading → anonymous → authenticated/error`), gọi `init()` khi mount; sau khi đăng nhập gọi `loadProjects()` (trừ `PLATFORM_ADMIN` — admin không gọi `/projects` để tránh 403), đồng bộ `project_id` trên URL vào project store, redirect mặc định (`/admin/health` cho admin, `/projects` cho vai trò khác), render `AppShell` + `ToastViewport`. `AppShell` hiển thị sidebar logo SVG (`.sidebar-logo`), menu theo RBAC, project switcher, badge role từ JWT, username, toggle Light/Dark/System (`data-testid="theme-light|dark|system"`), nút logout.
- **DiagramStudio**: nhúng Draw.io offline same-origin (`/drawio/?embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1`), nạp XML, lấy XML từ Draw.io (`{action:"export", format:"xml"}` → `{event:"export", xml}`), Lint XML (hiển thị mã lỗi), Lưu phiên bản (422 → hiển thị danh sách lỗi linter), tabs Assets/Flows/Ingest K8s/VA (upload file sanitized JSON + clusterrolebindings + rbac_roles + CSV), thêm asset/flow.
- **ComodelingQA**: câu hỏi 3 trạng thái `UNKNOWN/VERIFIED_TRUE/VERIFIED_FALSE` (SAC + DEV_INFRA cập nhật qua `PATCH /flows/{fid}/verification`), nút "Chạy lại Rule Engine" (`POST /rules/evaluate`, chỉ SAC), bảng passed controls.
- **FindingsBoard**: tabs `TM-Design` / `VA-CVE` / `VEX Suppressed`, filter severity/status/owner_type/search; Drawer chi tiết với `MaskedTabs` (Tổng quan / SAC Exploit Notes / VA Raw Evidence — 2 tab sau chỉ hiện với `view_exploit_notes`), SAC lưu notes qua `PATCH /sac-notes`, đổi trạng thái (SAC: tất cả; DEV_INFRA: tối đa `READY_FOR_RETEST`), đóng finding `CLOSED` (SAC), Export Excel (`POST /reports/excel`), Sync Jira (SAC).
- **UnmappedQueue**: `GET /unmapped`, chọn nhóm OPEN + `POST /unmapped/bulk-bind` (SAC).
- **RiskOwnerSignoff**: form phê duyệt (chỉ `RISK_OWNER` — `approve_risk_acceptance`), `POST /findings/{fid}/risk-acceptance`, bảng Immutable Snapshots (frozen_payload_hash, signer, thời gian, review_date), Modal chi tiết có `.word-page` preview + JSON bundle; `SECURITY_AUDITOR` chỉ đọc.
- **ProjectMembers**: `GET/POST/DELETE /projects/{pid}/members` (chỉ SAC ghi), modal xác nhận xoá.
- **AdminHealth**: `GET /admin/health` + `GET /admin/config` (chỉ `PLATFORM_ADMIN`).
- **AuditLogPage**: `GET /audit/events?limit=150` (chỉ `SECURITY_AUDITOR`/`RISK_OWNER`).

## 3. Design System (mục 4.7)

- **Theme**: 3 chế độ Light / Dark / System; `useThemeStore` lưu `localStorage["vaa.theme"]`, resolve `system` bằng `matchMedia("(prefers-color-scheme: dark)")`, bật/tắt class `.dark` trên `<html>` và `data-theme`; không dùng inline script trong `index.html`.
- **Tokens** (`src/styles/theme.css`): `--primary` (Light `#2563eb`, Dark `#60a5fa`), `--primary-fg`, `--primary-soft`, `--canvas`, `--surface`, `--sidebar`, `--border-subtle`, `--ink`, `--muted`, `--danger`, `--pass`, `--warn`, `--advisory`; severity tokens/classes:
  - `Critical`: Light `#881337` (rose-900) chữ trắng; Dark `#be123c` (rose-700) chữ trắng, border `#fb7185` (rose-400).
  - `High`: rose; `Medium`: amber; `Verified/Pass`: emerald; `VEX Suppressed`: violet; `Low`: slate.
- **Typography**: Inter variable self-hosted; số dùng `tabular-nums`; khoá kỹ thuật (`asset_key`, `flow_key`, `fingerprint`, `project_id`, `subject`, `snapshot_id`, `frozen_payload_hash`…) dùng `font-mono`.
- **3 vùng dark-mode đặc biệt**:
  - `.word-page` (và `.dark .word-page`): luôn nền trắng `#ffffff`, chữ `#111827` — preview báo cáo Word trong snapshot.
  - `.dark .sidebar-logo`: `filter: brightness(0) invert(1)` — logo sidebar thành trắng trên nền tối.
  - `.drawio-frame`: nền trắng `#ffffff`, border `var(--border-subtle)`, radius 10px — canvas Draw.io luôn sáng ở cả 2 theme.
- **Focus**: mọi control tương tác có `focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary` (Primary Blue).

## 4. Draw.io offline embed — kiểm soát `postMessage`

- `DrawioEmbed` kiểm tra **strict** `event.origin === expectedOrigin` (mặc định `window.location.origin`; có thể cấu hình `VITE_DRAWIO_ORIGIN`) trước khi đọc bất kỳ payload nào; message sai origin bị bỏ qua và báo `onRejectedMessage` (UI đếm "tin nhắn bị từ chối").
- Outbound `postMessage` luôn dùng `targetOrigin = expectedOrigin` (không bao giờ `"*"`).
- Chỉ xử lý `init` (nạp `initialXml`), `save`/`export` (cập nhật XML); bỏ qua payload không phải JSON/không có `event`.
- `nginx.conf`: `/drawio/` reverse-proxy tới container `drawio-offline` (network `internal: true`, không egress, không publish port) cùng origin; CSP bắt buộc; CSP trang chính thêm `connect-src 'self' http://localhost:18081` để token exchange OIDC tới Keycloak local hoạt động (không có domain ngoài).

## 5. Ma trận RBAC / masking trên UI

| Vai trò | Menu | Quyền ghi UI | Masking |
| :--- | :--- | :--- | :--- |
| `SAC_LEAD` / `SAC_ENGINEER` | Dự án, Diagram Studio, Co-modeling, Findings, Unmapped, Sign-off, Thành viên | Tạo dự án, sửa diagram/asset/flow/ingest, trả lời câu hỏi, chạy rule engine, sửa SAC notes/VA evidence, đổi mọi trạng thái, đóng CLOSED, bulk-bind, thêm/xoá member, Export Excel, Sync Jira | Thấy đầy đủ tab SAC Exploit Notes / VA Raw Evidence |
| `DEV_INFRA` | Dự án, Diagram Studio, Co-modeling, Findings, Unmapped, Sign-off, Thành viên | Chỉ trả lời câu hỏi co-modeling + đổi trạng thái finding tối đa `READY_FOR_RETEST` | Tab SAC Exploit Notes / VA Raw Evidence **không tồn tại trong DOM**; status select chỉ có `OPEN/IN_PROGRESS/READY_FOR_RETEST` |
| `RISK_OWNER` | Dự án, Diagram Studio, Co-modeling, Findings, Unmapped, Sign-off, Thành viên, Audit Log | Chỉ phê duyệt Risk Acceptance (`POST /findings/{fid}/risk-acceptance`) | Không có tab SAC notes; form duyệt chỉ hiện với RISK_OWNER |
| `SECURITY_AUDITOR` | Dự án, Diagram Studio, Co-modeling, Findings, Unmapped, Sign-off, Thành viên, Audit Log | Không có quyền ghi (read-only toàn bộ) | Thấy tab SAC notes/VA evidence nhưng textarea disabled, không có nút lưu |
| `PLATFORM_ADMIN` | Chỉ Sức khỏe hệ thống | `/admin/health`, `/admin/config` | Mọi route dự án (`#/projects`, `#/projects/:pid/*`) hiển thị card 403; không gọi `/projects` |

## 6. Kết quả kiểm thử

### Backend (pytest)

- `162 passed` (156 test của 1A + 1B, cộng 6 test hardening mới trong `backend/tests/test_hardening_backend.py`).
- Lệnh: `cd backend && ../.venv/bin/python -m pytest -q` (cần PostgreSQL test `sac-tm-pg-dev`).

### Frontend (vitest + build)

- `npm run build` (`tsc -b` strict + `vite build`) thành công.
- `npm test` (vitest 3.0.5, jsdom): **6 test files / 29 tests passed**:
  - `src/lib/drawio.test.ts` (6): embed params bắt buộc, same-origin URL, strict origin rejection (sai port/scheme/prefix/`null`/rỗng), parse message bỏ qua payload sai.
  - `src/components/DrawioEmbed.test.tsx` (4): từ chối message sai origin (không forward XML giả), chấp nhận `init/save/export` đúng origin, `postMessage` luôn dùng `targetOrigin` chính xác, wrapper `.drawio-frame`.
  - `src/components/MaskedTabs.test.tsx` (4): tab thiếu permission bị xoá khỏi DOM, chỉ hiện tab được cấp, render rỗng khi không còn tab.
  - `src/stores/theme.test.ts` (4): `localStorage["vaa.theme"]`, `.dark` trên `<html>`, resolve `system` theo `prefers-color-scheme`, khôi phục mode đã lưu, cycle Light→Dark→System.
  - `src/lib/auth.test.ts` (7): base64url, vector RFC 7636 S256, SHA-256("abc"), lưu/đọc/xoá token trong `sessionStorage`, decode JWT, từ chối state mismatch, exchange code kèm `code_verifier`.
  - `src/components/ui/Modal.test.tsx` (4): scroll lock + restore, Esc đóng, focus-visible Primary Blue ring, không render khi closed.

### Live Chromium (5 vai trò Keycloak thật)

Script: `scripts/verify_1c_live.mjs` (Playwright headless Chromium, `http://localhost:18080`, Keycloak realm `sac-tm`).

- **Kết quả: 52/52 checks PASS**, `0 console error`, `0 page error`, `0 CSP violation`, `0 external request`, `0 failed request`, `0 HTTP response ≥ 400`. Báo cáo JSON: `/tmp/verify_1c_report.json`; ảnh chụp: `/tmp/verify_1c/`.
- **Luồng đã chạy thật** (project `98b3290b-4e24-4a3a-b3f7-78e273ebade9`, tên `Payments Pilot 1C 1798187672494`):
  1. **SAC_LEAD** đăng nhập Keycloak (PKCE S256) → vào `#/projects` → tạo dự án mới → `#/projects/{pid}/diagram`.
  2. **Draw.io offline**: iframe `/drawio/?embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1`, nhận `init` (`data-ready="true"`, "Draw.io sẵn sàng"), 0 tin nhắn bị từ chối.
  3. **Theme**: Dark → `html.dark`, `localStorage["vaa.theme"]="dark"`, `.sidebar-logo` filter `brightness(0) invert(1)`, `.drawio-frame` nền `rgb(255,255,255)`; Light → bỏ `.dark`; System → lưu `"system"`.
  4. **Ingest K8s**: 4 workload · 1 ingress · 2 RBAC finding · +8 finding mới · shared base `registry.local/worker-base`; **Ingest VA**: 8 bản ghi · 2 khớp · 2 VEX suppressed · +4 finding · 3 nhóm unmapped.
  5. **Registry**: thêm 7 asset (`ext-user`, `ing-public`, `svc-auth`, `svc-payment-gw`, `svc-worker-recon`, `svc-worker-notify`, `db-core`) + 3 flow (`ext-user->svc-auth:https-login`, `ext-user->svc-payment-gw:https-webhook`, `svc-payment-gw->db-core:postgres-tls`).
  6. **Draw.io + Lint**: nạp XML lỗi → Lint hiển thị mã `BAD_ASSET_KEY`, `ORPHAN_ASSET`; nạp `sample_system_dfd_v0.drawio` → "Lấy XML từ Draw.io" nhận `{event:"export", xml}` → Lint OK (7 assets, 3 flows) → Lưu phiên bản `v1`.
  7. **Co-modeling**: 3 câu hỏi UNKNOWN; **Findings**: SAC lưu SAC Exploit Notes + VA Raw Evidence (2 toast "Đã lưu ghi chú SAC"), đóng 1 finding VA-CVE thành `CLOSED`, Export Excel tải file `sac-tm-{pid}.xlsx` (13.750 bytes), nút Sync Jira hiện đúng cho SAC.
  8. **Members**: SAC thêm `dev-infra` (subject `70f1f4cb-…`) role `DEV_INFRA` và `sac-riskowner` (subject `b5b7ccfb-…`) role `RISK_OWNER`.
  9. **DEV_INFRA**: thấy dự án nhờ membership; Diagram Studio read-only (không có nút "Nạp XML"); trả lời câu hỏi `R4 / ext-user->svc-auth:https-login` = `VERIFIED_FALSE`; mở finding chỉ thấy tab `Tổng quan` (không có SAC Exploit Notes / VA Raw Evidence trong DOM), status select chỉ có `OPEN/IN_PROGRESS/READY_FOR_RETEST`, chuyển finding sang `READY_FOR_RETEST`.
  10. **SAC** chạy lại Rule Engine (`rules.evaluated`).
  11. **RISK_OWNER**: phê duyệt Risk Acceptance (`review_date=2027-06-30`, justification) → sinh Immutable Snapshot (hash verified, `frozen_payload_hash` hiển thị); mở Modal chi tiết trong **Dark Mode**: `.word-page` nền `rgb(255,255,255)`, chữ `rgb(17,24,39)`; Audit Log page truy cập được (read-only).
  12. **SECURITY_AUDITOR**: Diagram Studio read-only; Risk Sign-off chỉ đọc (không có form duyệt), xem chi tiết snapshot; Findings thấy tab SAC Exploit Notes nhưng textarea `disabled`, không có nút lưu; Audit Log hiển thị đủ sự kiện: `project.created`, `project.member_added`, `diagram.uploaded`, `finding.sac_notes_updated`, `finding.status_changed`, `flow.verification_answered`, `rules.evaluated`, `snapshot.created`, `auth.login`.
  13. **PLATFORM_ADMIN**: đăng nhập vào thẳng `#/admin/health` (components database/kms/audit đều `ok`), sidebar chỉ có "Sức khỏe hệ thống", điều hướng `#/projects/{pid}/findings` và `#/projects` đều hiển thị card **403 — Không có quyền truy cập**; không gọi `/api/v1/projects` (0 response 403).
- **Ghi chú audit scope của RISK_OWNER**: `GET /audit/events` lọc RISK_OWNER theo `project_ids` trong token (đúng thiết kế, test `test_audit_log_endpoint_scope`); membership chỉ mở rộng phạm vi dữ liệu dự án qua RLS, không nới audit filter. Vì vậy trong live run RISK_OWNER mở được trang Audit Log nhưng bảng trống với dự án mới (token demo chỉ gán project `11111111-…`); SECURITY_AUDITOR đọc toàn bộ sự kiện trong tenant.

## 7. Cách chạy lại

```bash
# Backend tests (cần PostgreSQL test)
cd backend && ../.venv/bin/python -m pytest -q

# Frontend build + unit tests
cd frontend && npm run build && npm test

# Live stack (postgres, backend, frontend, drawio-offline, keycloak)
docker compose -f deploy/docker-compose.yml --env-file deploy/.env --profile sso up -d --build

# Live verification 5 vai trò (cần Chromium + Playwright)
node scripts/verify_1c_live.mjs
```

## 8. Ghi chú & giới hạn

- **Sync Jira**: nút "Sync Jira" hiển thị đúng cho SAC nhưng không bấm trong live run vì Jira chưa cấu hình (`SAC_JIRA_BASE_URL` rỗng) sẽ trả 503 và trình duyệt ghi console error; luồng Jira adapter/sync/webhook được kiểm thử ở backend (`test_jira_adapter.py`, `test_hardening_backend.py`).
- **Lint 422**: live run hiển thị mã lỗi linter qua `POST /diagrams/lint` (HTTP 200, `ok: false`) để giữ 0 console error; nhánh 422 khi `POST /diagrams` được xử lý trong `DiagramStudio.handleSave` (hiển thị `LintPanel` với `errors[{code,message,cell_id}]`) và được kiểm thử ở backend (`test_ingestion_api.py`, `test_drawio_linter.py` — đủ 13 mã lỗi).
- **Keycloak demo**: dùng H2 nhúng (`start-dev --import-realm`) chỉ cho dev/demo; production dùng Keycloak của tổ chức. Trên máy dev tải cao, Keycloak có thể mất vài phút để khởi động lại.
- **Không có UI library/theme ngoài**: chỉ Tailwind v4 + primitives nội bộ; không gọi CDN, không font ngoài, không inline script trong `index.html`.
