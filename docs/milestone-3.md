# Milestone 3 — RBAC VA tối ưu 4 vai trò (Part A) + Word Exporter, CycloneDX TM-BOM 2.0, KPI Dashboard, UI Polish (Part B)

> Trạng thái: **Hoàn tất — Final Delivery Package v4.1 (đã qua nhịp tái cấu trúc & tối giản Frontend UI/UX, nhịp nâng cấp Frontend cuối cùng, nhịp chỉnh chuẩn cuối, nhịp sửa lỗi nghiệm thu, nhịp sửa 4 lỗi hiển thị và nhịp hoàn thiện cuối Visual Craft Polish + Code Modularization)**. Backend `843 passed`, Frontend `83/83 tests` (16 files) + build sạch, Live Chromium 4 vai trò `65/65 checks` với 0 console error / 0 CSP violation / 0 external request / 0 HTTP lỗi.

## 1. Part A — RBAC tối ưu 4 vai trò + GRC Approval Fields

### 1.1 Ma trận vai trò (strict SoD trên JWT)

| Quyền | VA_LEAD | VA_ENGINEER | DEV_INFRA | PLATFORM_ADMIN |
|---|---|---|---|---|
| Phạm vi dự án | Toàn bộ dự án cùng tenant (`sac_project_allowed() = true`) | Dự án được gán (token `project_ids` ∪ `project_memberships`) | Dự án được gán | Không có dự án nào (0 dòng RLS) |
| Đọc dữ liệu dự án | ✅ | ✅ | ✅ | ❌ 403 / 0 dòng |
| Ghi kỹ thuật (assets/flows/diagrams/findings/assumptions/unmapped) | ✅ | ✅ | ❌ (chỉ 5 trường verification trên flow) | ❌ |
| Xem SAC Exploit Notes / VA Raw Evidence | ✅ | ✅ | ❌ (API không trả, UI xoá khỏi DOM) | ❌ |
| Đóng finding (`CLOSED`) | ✅ | ✅ | ❌ (tối đa `READY_FOR_RETEST`) | ❌ |
| Risk Acceptance (`disposition = ACCEPT`) + `INSERT assessment_snapshots` | ✅ **duy nhất** | ❌ 403 API + trigger/RLS | ❌ 403 + trigger/RLS | ❌ |
| Sửa `projects.ai_policy` / `glossary_terms` (kể cả khi tạo dự án) | ✅ | ❌ 403 | ❌ 403 | ❌ |
| Quản lý thành viên (`POST/DELETE /members`) | ✅ | ❌ 403 (chỉ tự membership khi tạo dự án) | ❌ 403 | ❌ |
| Đọc `GET /audit/events` | ✅ (toàn tenant, read-only) | ❌ 403 | ❌ 403 | ❌ 403 |
| AI Advisory (preview/analyze/accept/dismiss) | ✅ | ✅ | ❌ 403 | ❌ 403 |
| Xuất báo cáo | Excel, Word, TM-BOM | Excel, Word, TM-BOM | Excel, TM-BOM (Word 403) | ❌ 403 |
| `/admin/*` | ❌ 403 | ❌ 403 | ❌ 403 | ✅ |

- `resolve_canonical_role()` chỉ chấp nhận đúng 1 trong 4 role; token mang >1 role hoặc role legacy (`SAC_LEAD`, `SAC_ENGINEER`, `RISK_OWNER`, `SECURITY_AUDITOR`) → **401**.
- `/auth/me` trả permissions matrix cho 4 vai trò: `read_project_data`, `write_project_data`, `view_exploit_notes`, `approve_risk_acceptance`, `close_finding`, `read_audit_log`, `platform_admin`.

### 1.2 Migration `0004_rbac_va_optimized` (down_revision `0003_m2_ai_advisory`)

- **GRC fields**:
  - `findings`: thêm `external_approver_name`, `approval_reference`; CHECK `ck_findings_accept_requires_approval_fields`: `disposition = 'ACCEPT'` bắt buộc `risk_acceptance_review_date IS NOT NULL` + `external_approver_name`/`approval_reference` non-null và không rỗng sau `trim()`.
  - `assessment_snapshots`: thêm `external_approver_name`, `approval_reference`, `recorded_by`; CHECK `ck_assessment_snapshots_approval_fields` bắt buộc cả 3 non-null/non-blank.
  - Backfill dữ liệu cũ: ACCEPT findings/snapshots nhận `LEGACY_RISK_OWNER` / `LEGACY_APPROVAL`, `recorded_by = approved_by`. Backfill chạy dưới `sac_owner` nên migration tạm `NO FORCE ROW LEVEL SECURITY` + `DISABLE TRIGGER trg_snapshots_append_only` rồi bật lại `FORCE`/`ENABLE` — cần thiết cho DB đã có dữ liệu (đã xác nhận trên live DB: 6 membership `SAC_LEAD/RISK_OWNER` → `VA_LEAD`).
- **Membership**: `ck_project_memberships_role_valid` chỉ cho `VA_LEAD`, `VA_ENGINEER`, `DEV_INFRA`; map `SAC_LEAD/RISK_OWNER/SECURITY_AUDITOR → VA_LEAD`, `SAC_ENGINEER → VA_ENGINEER`.
- **RLS 11 bảng** (`projects, assets, flows, diagrams, findings, finding_affected_assets, assumptions, assessment_snapshots, project_memberships, unmapped_va_queue, ai_advisory_proposals`):
  - `sac_project_allowed(project_id)`: `sac_current_role() = 'VA_LEAD'` OR wildcard OR allowlist.
  - `projects`: SELECT read roles; INSERT `VA_LEAD/VA_ENGINEER`; UPDATE chỉ `VA_LEAD`.
  - `assessment_snapshots`: INSERT chỉ `VA_LEAD`.
  - `project_memberships`: SELECT cho VA_LEAD (toàn tenant), VA_ENGINEER (dự án được gán), DEV_INFRA (chỉ dòng của chính mình); INSERT VA_LEAD hoặc VA_ENGINEER tự thêm mình với `role='VA_ENGINEER'`; UPDATE/DELETE chỉ VA_LEAD.
  - `findings`: UPDATE VA_LEAD (mọi cột), VA_ENGINEER (`WITH CHECK disposition <> 'ACCEPT'`), DEV_INFRA (`status IN ('OPEN','IN_PROGRESS','READY_FOR_RETEST') AND disposition <> 'ACCEPT'`).
  - `ai_advisory_proposals`: SELECT `VA_LEAD/VA_ENGINEER`; INSERT/UPDATE `VA_LEAD/VA_ENGINEER`; DEV_INFRA/PLATFORM_ADMIN 0 dòng.
- **Trigger `sac_findings_guard`**:
  - `VA_LEAD`: ACCEPT bắt buộc đủ 3 trường GRC (raise `insufficient_privilege`).
  - `VA_ENGINEER`: cấm set `disposition='ACCEPT'`, cấm đổi disposition của finding đã ACCEPT, cấm set 3 trường risk acceptance.
  - `DEV_INFRA`: chỉ UPDATE, status tối đa `READY_FOR_RETEST`, chỉ được đổi `status` (mọi cột khác bất biến).
- **Downgrade** đầy đủ: drop policies, khôi phục constraint/policy 5 vai trò cũ, xoá cột GRC.

### 1.3 API & Service thay đổi

- `POST /projects`: `VA_LEAD`/`VA_ENGINEER` được tạo; creator nhận self-membership (`VA_LEAD` hoặc `VA_ENGINEER`); `VA_ENGINEER` gửi `ai_policy != DISABLED` hoặc `glossary_terms` → **403**.
- `PATCH /projects/{pid}`, `POST/DELETE /projects/{pid}/members`: chỉ `VA_LEAD`.
- `POST /findings/{fid}/risk-acceptance`: chỉ `VA_LEAD`; body bắt buộc `review_date`, `external_approver_name` (1..200, trim non-blank), `approval_reference` (1..500, trim non-blank), `justification` (10..2000); lưu 3 trường vào `findings` + `assessment_snapshots` + `frozen_bundle_enc` (tham gia `frozen_payload_hash` SHA-256); audit `risk_acceptance.approved` kèm `external_approver_name`, `approval_reference`, `snapshot_id`.
- Finding đã `ACCEPT`: mọi role bị chặn `PATCH /disposition` (403); `VA_ENGINEER`/`DEV_INFRA` bị chặn `PATCH /status` và `PATCH /sac-notes` (403); `VA_LEAD` vẫn cập nhật được.
- `POST /jira/sync`: `VA_ENGINEER` bỏ qua finding đã ACCEPT (tránh RLS violation); `VA_LEAD` push được; Jira webhook vẫn chạy dưới `DEV_INFRA` và từ chối finding ACCEPT.
- `GET /audit/events`: chỉ `VA_LEAD`, lọc theo `tenant_id` của token (không còn membership scope).
- `GET /projects/{pid}/snapshots/{sid}`: trả thêm `recorded_by`, `external_approver_name`, `approval_reference`.
- `deploy/keycloak-realm.json`: 4 realm roles + 4 demo users `va-lead` (VA_LEAD), `va-engineer` (VA_ENGINEER), `dev-infra` (DEV_INFRA), `sac-admin` (PLATFORM_ADMIN), mật khẩu `Demo@12345`.

### 1.4 UI Part A (đã tối giản trong nhịp refactor v4.1 — xem mục 4)

- `RiskOwnerSignoff.tsx` → **Risk Acceptance**: header 1 hàng + 1 Primary `Phê duyệt mới` (chỉ `VA_LEAD`); form trong Modal với nhãn thuần Việt `Finding`, `Người phê duyệt *`, `Chứng từ xác nhận *`, `Ngày rà soát lại *`, `Lý do chấp nhận *`; bảng 7 cột `Mã Snapshot` (8 ký tự + copy), `Finding`, `Người phê duyệt`, `Chứng từ`, `Ngày rà soát`, `Thời gian ký`, `Thao tác` (`Xem`); `VA_ENGINEER`/`DEV_INFRA` chỉ thấy badge `Chỉ xem` + bảng read-only; Modal chi tiết hiển thị `approved_by`, `recorded_by`, `external_approver_name`, `approval_reference`, `review_date`, hash + preview `.word-page` nền trắng.
- `ProjectSettings.tsx` (thay `ProjectMembers.tsx`): 2 tab `Thành viên` + `Chính sách AI & Từ điển`; `VA_LEAD` thêm/xoá thành viên và lưu `ai_policy`/`glossary_terms`; `VA_ENGINEER` chỉ xem (input disabled, không nút lưu); `DEV_INFRA` bị chặn bởi ForbiddenCard; route cũ `#/projects/:pid/members` mở tab `Thành viên`.
- `ProjectsPage.tsx`: bỏ modal "Chính sách AI" (đã chuyển vào `ProjectSettings`); header 1 hàng + icon-only refresh + 1 Primary `Tạo dự án`; bảng gọn `Tên dự án`, `Mã dự án` (8 ký tự), `Chính sách AI`, `Ngày tạo`.
- `FindingsBoard.tsx`: 3 tab `TM-Design`, `VA-CVE`, `VEX đã lọc`; lọc gọn `Tìm kiếm` + `Mức độ`, `Trạng thái`, `Đội ngũ`; header chỉ 1 Primary `Đồng bộ Jira` (VA_LEAD/VA_ENGINEER), bỏ Export Excel (đã gom về KPI); Drawer ẩn tab SAC Notes/VA Evidence với `DEV_INFRA`, bỏ dòng nhắc RBAC thừa.
- `AppShell.tsx` / `App.tsx`: sidebar 240↔60px (3 nhóm `Tổng quan` / `Đánh giá` / `Quản trị`), `TriageHub` 3 tab, `ProjectSettings`, `Risk Acceptance`, `Audit Log` chỉ `VA_LEAD`, `Sức khỏe hệ thống` chỉ `PLATFORM_ADMIN`; route cũ `questions/unmapped/ai/members` được map sang màn mới.

## 2. Part B — Milestone 3

### 2.1 Word Exporter (`app/adapters/word_exporter.py`, python-docx)

- `POST /api/v1/projects/{pid}/reports/word` (VA_LEAD/VA_ENGINEER; DEV_INFRA/PLATFORM_ADMIN 403) → `.docx`, `Content-Disposition: attachment`, audit `report.word_exported` (exporter `word-docx`, counts assets/flows/findings/assumptions/snapshots).
- Cấu trúc báo cáo: **1** Thông tin dự án & Scope, **2** Tóm tắt Executive KPI, **3** Asset/Flow Registry, **4** TM-Design, **5** VA-CVE chia **5.1 APP / 5.2 INFRA_SIDECAR / 5.3 SHARED_BASE**, **6** VEX Suppressed, **7** Assumptions, **8** Risk Acceptance / Immutable Snapshots (kèm `external_approver_name`, `approval_reference`, `recorded_by`, `frozen_payload_hash`).
- Không bao giờ chứa `sac_exploit_notes` / `va_raw_evidence` (bundle không load ciphertext; test parse lại docx xác nhận không có secret).
- `GET /api/v1/projects/{pid}/reports/word/preview` (VA_LEAD/VA_ENGINEER) trả JSON cấu trúc cho `.word-page`; UI mở Modal "Word Report Preview (.docx)" với nút tải `.docx`. `.word-page` giữ nền `#ffffff` / chữ `#111827` ngay cả ở Dark Mode (kiểm chứng live: `rgb(255, 255, 255)` / `rgb(17, 24, 39)`).

### 2.2 CycloneDX TM-BOM 2.0 (`app/adapters/cyclonedx_tmbom.py`)

- `POST /api/v1/projects/{pid}/reports/tmbom` (3 role đọc; PLATFORM_ADMIN 403) → JSON `application/json`, audit `report.tmbom_exported`.
- `bomFormat: "CycloneDX"`, `specVersion: "1.5"`, `serialNumber: urn:uuid:...`, `metadata.tools = [{vendor: SAC, name: sac-tm-tmbom-exporter, version: 2.0.0}]`, `metadata.properties` có `sac:tmbom:schema = sac-tm.tmbom.v2`, `metadata.component` là project.
- `components` từ assets (`bom-ref: asset:<asset_key>`, properties owner_team/zone/lifecycle/exposure flags); `services` từ flows (`bom-ref: flow:<flow_key>`); `dependencies`: flow → [source asset, target asset], asset → incoming flows.
- `vulnerabilities` từ findings: `ratings.severity` map Critical/High/Medium/Low → critical/high/medium/low; `affects` trỏ asset; `analysis.state` theo VEX: `CLOSED/OBSOLETE → resolved`, `SUPPRESSED_BY_VEX` hoặc `vex_status ∈ {NOT_AFFECTED, FIXED, FALSE_POSITIVE} → not_affected`, còn lại `exploitable`; properties giữ fingerprint/jira_tag/owner_type/status/disposition/vex_status/GRC fields.
- `annotations`: mỗi assumption và mỗi snapshot (kèm `external_approver_name`, `approval_reference`, `recorded_by`, `frozen_payload_hash`).
- Không chứa notes/evidence (test + live parse JSON xác nhận).

### 2.3 KPI Dashboard (`app/services/kpi_service.py`, `GET /projects/{pid}/kpi`, `frontend/src/pages/KpiDashboard.tsx`)

- `findings`: `total`, `by_severity`, `by_jira_tag`, `by_owner_type`, `by_status`, `tm_design{total, by_severity}`, `va_cve{total, by_severity}`, `vex_suppressed`, `pending_decommission`.
- `ai_advisory`: `has_proposals`, `total`, `pending_review`, `accepted`, `dismissed`, `reviewed`, `acceptance_rate = ACCEPTED/(ACCEPTED+DISMISSED)`, `false_positive_rate = DISMISSED/(ACCEPTED+DISMISSED)` (round 4 chữ số, `null` khi chưa có proposal; UI hiển thị "Chưa có đề xuất AI nào").
- `governance`: `assumptions_total`, `assumptions_overdue` (`due_date < today` và status không thuộc `VERIFIED/CLOSED`), `risk_acceptance_total/overdue/due_soon` (`review_date < today` / `today ≤ review_date ≤ today+30d`), `tier1_total/closed/closure_rate` (Critical/High đã `CLOSED`).
- UI: route `#/projects/:pid/kpi`; KPI value 24px (`text-kpi`), card title 15px (`text-card-title`), radius 10px (`rounded-card`), `tabular-nums`; SVG bars cho severity + stacked bars TM-Design vs VA-CVE và APP/INFRA_SIDECAR/SHARED_BASE bằng flex div `w-full` (không dùng chart library), bắt đầu sát mép trái thẳng hàng nhãn; menu `Xuất báo cáo ▾` dùng `useAnimatedPresence` (140ms), có Word preview `.word-page` + tải `.docx`, Excel 6 sheet, CycloneDX TM-BOM; DEV_INFRA không thấy nút Word.

### 2.4 UI Polish (cập nhật sau refactor v4.1)

- `Toast`: neo giữa mép trên (`fixed top-2 left-1/2 -translate-x-1/2 z-[60] w-full max-w-sm`, `gap-1.5`), thanh mảnh 1 dòng `px-3 py-1.5 text-[12.5px]` (title + " — message" truncate), vào 180ms / ra 160ms, tự ẩn sau **3s** (`TOAST_TTL_MS = 3000`), tối đa **2 toast** (`TOAST_MAX = 2`, toast cũ nhất bị loại), nút đóng có focus ring Primary Blue; không che nút hành động Header/footer Modal.
- `SAC_AI_PROVIDER=disabled` là mặc định trong `.env.example` và `deploy/docker-compose.yml` (`${SAC_AI_PROVIDER:-disabled}`); README ghi rõ mặc định khoá AI.

## 3. Kết quả kiểm thử

### Backend — `cd backend && ../.venv/bin/python -m pytest -q`

```text
843 passed, 1 warning in 57.84s
```

Bao gồm các bộ test mới/cập nhật cho Part A + Part B:
- `tests/test_rls_isolation.py`: RLS ENABLE+FORCE trên đủ **11 bảng**; cross-tenant SELECT/INSERT/UPDATE/DELETE bị chặn cho VA_LEAD (kể cả `project_scope="*"` và token cấu hình sai); PLATFORM_ADMIN 0 dòng trên 11 bảng; VA_ENGINEER bị chặn snapshot/policy/members/ACCEPT ở DB; DEV_INFRA chỉ đổi status tối đa READY_FOR_RETEST; VA_LEAD ACCEPT thiếu 3 trường GRC bị CHECK/trigger từ chối; snapshot bất biến kể cả superuser; FAA cross-project; tenant mismatch; AI proposals cross-tenant.
- `tests/test_rbac_negative.py`: ma trận 4 vai trò qua API (403/404/422/201), Risk Acceptance 3 trường (422 khi thiếu/blank), snapshot hash + bundle GRC fields, VA_ENGINEER Maker-Checker 403, DEV_INFRA không thấy notes/evidence, audit VA_LEAD tenant-wide, token legacy/multi-role 401, `/auth/me` permissions, `rbac.denied` audit, project/member lifecycle.
- `tests/test_rbac_va_optimized.py`: unit RBAC helpers, schema/CHECK constraints migration 0004, `sac_project_allowed`, audit metadata GRC, VA_ENGINEER AI accept/dismiss, Jira sync bỏ qua ACCEPT cho VA_ENGINEER, chặn VA_ENGINEER set `ai_policy/glossary_terms` khi tạo dự án, chống leo quyền qua membership row.
- `tests/test_m3_exports_kpi.py`: WordExporter parse lại bằng python-docx (đủ heading 1→8, 5.1/5.2/5.3, bảng GRC, không secret) + endpoint + audit; CycloneDX TM-BOM structure/dependencies/VEX mapping/annotations + endpoint + audit; KPI formulas (acceptance rate, FP rate, overdue assumptions, overdue/due-soon risk acceptance, tier-1 closure) + empty project (`null` rates).
- Các file cập nhật theo 4 vai trò: `test_oidc_auth.py`, `test_audit_scope_membership.py`, `test_project_membership.py`, `test_envelope_encryption.py`, `test_audit_sink.py`, `test_findings_nonce.py`, `test_jira_adapter.py`, `test_excel_exporter.py`, `test_hardening_backend.py`, `test_ingestion_api.py`, `test_ai_gateway.py`, `test_airgap_compose.py`, `test_ports_contract.py`, `test_schema_integrity.py`.

### Frontend — `cd frontend && npm run build && npm test`

```text
tsc -b && vite build  → ✓ built in 1.99s
vitest run            → Test Files 15 passed (15) · Tests 73 passed (73)
```

Test mới/cập nhật:
- `stores/ui.test.ts` (mới): sidebar mặc định mở rộng ≥1280px / thu gọn <1280px, toggle ghi `localStorage[vaa.sidebar]` = `collapsed`/`expanded`, restore khi load, `syncSidebarForViewport` chỉ auto khi chưa touched.
- `pages/TriageHub.test.tsx` (mới): 3 tab + badge counts, 1 Primary theo tab (`Chạy lại Rule` / `Gán hàng loạt` / `Phân tích AI`), legacy `initialTab="unmapped"`, DEV_INFRA ẩn tab AI + fallback về Câu hỏi, `ai_policy=DISABLED` disable Phân tích AI.
- `Toast.test.tsx`: top-center (`top-2 left-1/2 -translate-x-1/2`), `max-w-sm`, `py-1.5`, tối đa 2 toast, auto-dismiss 3s, 1 dòng title + message, exit 160ms.
- `KpiDashboard.test.tsx`: KPI cards (làm tròn `33% · 1/3`, `67%`, `33%`), SVG bars, dropdown `Xuất báo cáo` (Excel/TM-BOM/Word), Word preview `.word-page`, empty AI, DEV_INFRA ẩn Word + ẩn card AI.
- `RiskAcceptance.test.tsx`: mở Modal bằng `Phê duyệt mới`, validate 3 trường GRC, payload POST, badge `Chỉ xem` cho VA_ENGINEER, bảng 7 cột, Modal chi tiết `.word-page`.
- `AiAdvisory.test.tsx`: chạy qua `TriageHub initialTab="ai"`, khóa khi `ai_policy=DISABLED`, Pre-flight Drawer + Esc/scroll lock, analyze confirm token, guardrail 422, 409 payload_changed, `Chấp nhận`/`Bỏ qua` (nhãn tiếng Việt, toast mới).
- `lib/diagramDraft.test.ts` (mới, 6 tests): `zoneMeta`/`zoneOrder`, `iconKeyForAsset`/`iconSvg`/`iconDataUri` (data URI inline SVG, không base64), `formatSelectorChips`/`exposureFlagChips`, 7 `component_type` OWASP/STRIDE + suy luận mặc định, `buildDraftDrawioXml` (label `html=1`, icon label dưới) / `applyRiskOverlay` / `computeAttackPath`.
- `hooks/useAnimatedPresence.test.tsx` (mới, 3 tests): enter mount/visible, exit trễ theo `exitDuration`, reduced-motion bỏ animation.
- `pages/DiagramStudio.test.tsx` (mới, 7 tests): header canvas-first + segmented `Vẽ sơ đồ`/`Xem trực quan`, Smart Inspector 3 tab + search + zone groups, `Tự dựng nháp DFD` + lint/save, Risk Overlay tự khôi phục XML sạch trước khi lưu, topology + Attack Path + AssetDrawer phẳng, lưu `component_type` từ AssetDrawer và modal `+ Thêm Asset`.
- Cập nhật `Modal.test.tsx`, `Toast.test.tsx`, `KpiDashboard.test.tsx`, `DrawioEmbed.test.tsx` (6 tests, có `exportImage` PNG/SVG và seed 2 thư viện `SAC DFD Standard` + `Networks`).

### Live Chromium — `node scripts/verify_3_live.mjs`

```text
SUMMARY {"total":55,"failed":[],"consoleErrors":0,"csp":0,"external":0,"badResponses":0}
```

- Stack Docker rebuild + migration 0004 chạy trên live DB (`alembic_version = 0004_rbac_va_optimized`, 6 membership cũ → `VA_LEAD`), Keycloak realm import lại 4 user.
- **Sidebar 240↔60 (cả 4 vai trò)**: mở rộng mặc định `240px` (`data-collapsed="false"`), toggle → `60px` + `localStorage[vaa.sidebar]="collapsed"`, toggle lại → `240px` + `"expanded"`; icon rail có tooltip `Tổng quan KPI` (hover opacity 1), badge chấm `nav-triage-badge`; 3 nhóm `Tổng quan` / `Đánh giá` / `Quản trị`; footer chỉ tenant + nút toggle (không còn dòng `RBAC 4 vai trò · RLS enforced`); topbar không còn UUID cạnh dropdown.
- **VA_LEAD**: tạo dự án `CLOUD_ZDR` qua UI → Draw.io v0 không spinner → seed assets/flows → `Sơ đồ & Đầu vào`: Smart Inspector 3 tab, `Tự dựng nháp DFD` tạo 4 zone + 3 thư viện offline + 7 `component_type` geometry, lint OK, lưu v1 sạch; `Lớp rủi ro` highlight findings rồi lưu v2 sạch/tắt overlay; version popover + reload; xuất PNG/SVG offline; Inspector thu gọn/mở rộng + fullscreen; `Xem trực quan` 4 zone + Attack Path + AssetDrawer → `Hàng đợi xử lý`: 3 tab `Câu hỏi xác minh` / `VA chưa khớp` / `Đề xuất AI`, legacy routes `/questions`, `/unmapped`, `/ai` đúng tab → AI preview/analyze (mock ZDR) → `Chấp nhận` tạo finding TM-Design + `Bỏ qua` có lý do → Findings Board 3 tab `TM-Design` / `VA-CVE` / `VEX đã lọc`, lọc `Mức độ`/`Trạng thái`/`Đội ngũ`, chỉ 1 Primary `Đồng bộ Jira`, không còn Export Excel → Risk Acceptance: 1 Primary `Phê duyệt mới` mở Modal 3 trường GRC, bảng 7 cột (không còn cột UUID `NGƯỜI KÝ`/`RECORDED_BY`), copy mã snapshot, Modal chi tiết `.word-page` → snapshot bất biến (`recorded_by`, hash 64-hex) → KPI Dashboard (6 findings, `20% · 1/5`, acceptance `50%`, FP `50%`, `1 chấp nhận · 1 bỏ qua · 2 chờ duyệt`, overdue assumptions 1, overdue RA 1, due-soon RA 1) → dropdown `Xuất báo cáo` tải Excel + TM-BOM (CycloneDX 1.5, 6 vulnerabilities, VEX resolved/not_affected/exploitable, 4 annotations) → mở Word preview trong **Dark Mode** (`.word-page` nền trắng `rgb(255,255,255)`, chữ `rgb(17,24,39)`) → tải `.docx` (40 KB, parse lại đủ heading + GRC fields, không secret) → `Cài đặt dự án` (legacy `/members`): thêm VA_ENGINEER/DEV_INFRA, tab `Chính sách AI & Từ điển` lưu glossary `PAY-GW, CARD-VAULT` → Audit Log compact (Sự kiện/Kết quả/Thời gian nowrap, Actor rút gọn + role badge, Chi tiết truncate, click dòng mở Drawer JSON) đủ `project.created`, `ai.*`, `risk_acceptance.approved`, `snapshot.created`, `report.word_exported`, `report.tmbom_exported`, `project.member_added`.
- **Nhịp nâng cấp Frontend cuối cùng (VA_LEAD)**: `diagram_draft_lint_save_clean` — draft suggestion hiện khi v0 có assets/flows, Draw.io sidebar hiển thị đủ 3 thư viện `SAC DFD Standard` / `Kubernetes` / `Networks` + 9 stencil shapes, nháp DFD đủ 4 zone EXTERNAL/DMZ/APP/DATA + nodes + flows + 7 `component_type` geometry, lint OK, lưu v1 sạch; `diagram_risk_overlay_clean_save` — bật `Lớp rủi ro` highlight `Team-Payment · 2 findings`, `Team-Platform · 1 findings`, `Team-Data · 1 findings`, lưu v2 tự khôi phục XML sạch và tắt overlay; `smart_inspector_assets_flows_ingest` — 3 tab Assets/Flows/Nạp K8s / VA, zone groups EXTERNAL/APP/DATA, Smart Card không lộ raw JSON, search lọc đúng, copy `asset_key` đổi Check, Flow card badge `5 chờ xác minh`, FlowDrawer mở được, 2 dropzone K8s/VA; `visual_topology_attack_path_and_asset_drawer` — 4 cột Trust Boundary, Attack Path `3 node · 2 luồng trên đường tấn công`, AssetDrawer hiển thị Findings đang mở, selectors `fqdn`/`k8s_workload`, Exposure Flags, nút `Xem Findings của asset`; `diagram_export_png_svg_offline` — version popover lịch sử + reload, xuất PNG 37,132 bytes (magic `89504e470d0a1a0a`) và SVG 16,600 bytes; `diagram_inspector_collapse_and_fullscreen` — Inspector 360px ↔ 0 + `localStorage[vaa.diagramInspector]`, fullscreen `fixed inset-0`; `kpi_stacked_bars_aligned_left` — 2 stacked bar `TM-Design vs VA-CVE` và `APP / Sidecar / Shared Base` có `labelLeft = barLeft = 860`, `barWidth = 549`, `w-full`; `kpi_toast_centered_no_overlap` — toast top 12, centerX = viewportCenter, class `top-3 left-1/2 -translate-x-1/2`, không đè nút `Xuất báo cáo ▾`.
- **VA_ENGINEER**: sidebar 240↔60 OK; menu có KPI + Hàng đợi xử lý + Cài đặt dự án, không có Audit Log; Risk Acceptance badge `Chỉ xem` (không nút Phê duyệt mới/form); Cài đặt dự án read-only (input policy/glossary disabled, không nút lưu); API 403 cho risk-acceptance / `PATCH project` / members / audit; Word + TM-BOM + KPI 200; tạo dự án 201 kèm self-membership `VA_ENGINEER`; tạo dự án với `ai_policy=CLOUD_ZDR` bị 403; tab `Đề xuất AI` truy cập được.
- **DEV_INFRA**: sidebar 240↔60 OK; menu có KPI/Hàng đợi xử lý/Findings/Risk Acceptance, không có Cài đặt dự án/Audit Log; `/ai` và `/settings` hiện ForbiddenCard; KPI không có Word + ẩn card Hiệu quả AI; Drawer finding ẩn tab SAC Exploit Notes/VA Raw Evidence; API findings không lộ notes/evidence; `CLOSED` 403, `READY_FOR_RETEST` 200; Word 403, TM-BOM 200; audit 403; risk-acceptance 403.
- **PLATFORM_ADMIN**: sidebar 240↔60 OK; chỉ menu `Sức khỏe hệ thống`; `/admin/health` 200 (RLS enforced); projects/kpi/audit/word/tmbom đều 403; `#/projects` hiện ForbiddenCard.
- Ảnh chụp: `/tmp/verify_3/` (01-diagram-studio, 02-visual-attack-path, 03-diagram-focus, 02-triage-hub, 03-findings, 04-risk-acceptance, 05-kpi-dashboard, 05b-kpi-sidebar-collapsed, 06-word-preview-dark, 07-audit, 08-settings, 09-engineer-ai, 10-dev-kpi, 11-admin-health) + `export-dfd.png`, `export-dfd.svg`, `export.xlsx`, `tmbom.json`, `report.docx`.

## 4. Nhịp tái cấu trúc & tối giản Frontend UI/UX (v4.1)

Chỉ Frontend — **không sửa** logic bảo mật/RLS/API backend; giữ custom theme Tailwind v4 (không cài UI library/CDN/font ngoài).

- **Sidebar icon rail 240↔60px** (`stores/ui.ts` + `AppShell.tsx`): lưu `vaa.sidebar` = `collapsed`/`expanded`, mặc định thu gọn dưới breakpoint 1280px, `syncSidebarForViewport` chỉ auto khi người dùng chưa toggle; 3 nhóm `Tổng quan` (Dự án, Tổng quan KPI), `Đánh giá` (Sơ đồ & Đầu vào, Hàng đợi xử lý + badge tổng, Findings), `Quản trị` (Risk Acceptance, Cài đặt dự án, Audit Log, Sức khỏe hệ thống); collapsed có logo, divider, icon căn giữa, tooltip, badge chấm; footer chỉ tenant + nút toggle; topbar bỏ UUID cạnh dropdown.
- **1 nút Primary / trang**: header 1 hàng, tiêu đề 22px `font-semibold`, xóa subtitle dài giải thích kỹ thuật; thao tác phụ gom dropdown `▾` hoặc icon-only `RefreshCw` có tooltip `Làm mới`.
- **TriageHub** (`pages/TriageHub.tsx`): gộp Co-modeling QA + Unmapped Queue + AI Advisory thành 3 tab `Câu hỏi xác minh` / `VA chưa khớp` / `Đề xuất AI` (ẩn với DEV_INFRA) kèm badge; Primary theo tab `Chạy lại Rule` / `Gán hàng loạt` / `Phân tích AI`; route cũ `questions`/`unmapped`/`ai` render đúng tab; `stores/triage.ts` chỉ gọi `/ai/proposals` khi `ai_policy=CLOUD_ZDR` (tránh 403).
- **ProjectSettings** (`pages/ProjectSettings.tsx`): gộp Thành viên + Chính sách AI & Từ điển; VA_LEAD sửa, VA_ENGINEER chỉ xem, DEV_INFRA 403; route cũ `members` → tab `Thành viên`.
- **KPI Dashboard**: 1 Primary dropdown `Xuất báo cáo ▾` (Word preview `.word-page` + tải, Excel 6 sheet, CycloneDX TM-BOM; ẩn Word với DEV_INFRA); 4 KPI cards `Tổng findings`, `Đóng Critical/High` (`20% · 1/5`), `VEX đã lọc`, `Chờ ngừng dùng`; 2 chart cards `Theo mức độ` + `Phân bổ nguồn & đội ngũ`; card `Hiệu quả AI` (2 số + 1 dòng tóm tắt, ẩn hẳn với DEV_INFRA); card `Quản trị rủi ro` 3 chỉ số.
- **Risk Acceptance**: form trong Modal mở bằng `Phê duyệt mới`; bảng 7 cột gọn, bỏ cột UUID; Modal chi tiết giữ `.word-page`.
- **Findings**: 3 tab `TM-Design`/`VA-CVE`/`VEX đã lọc`, lọc gọn, 1 Primary `Đồng bộ Jira`, bỏ Export Excel (gom về KPI), Drawer ẩn notes với DEV_INFRA.
- **Audit Log**: bảng compact `Sự kiện`/`Actor`/`Kết quả`/`Thời gian`/`Chi tiết` (nowrap, Actor rút gọn + role badge, Chi tiết truncate), click dòng mở Drawer JSON đầy đủ.
- **Diagram Studio**: canvas-first full-height `-m-5 h-[calc(100vh-56px)]`, header 1 hàng gồm title, segmented `Vẽ sơ đồ`/`Xem trực quan`, version pill `vN ▾` (popover lịch sử + reload + refresh), lint badge gọn, `Lớp rủi ro`, toggle Inspector lưu `localStorage[vaa.diagramInspector]`, fullscreen, menu `XML ▾` 6 mục (`Tự dựng nháp DFD`, `Kiểm tra lỗi XML`, `Nạp file XML`, `Tải lại canvas`, `Xuất PNG`, `Xuất SVG`) và 1 Primary `Lưu phiên bản`; Smart Inspector 360px 3 tab `Assets`/`Flows`/`Nạp K8s / VA`; giữ bản vá Draw.io v0 không spinner.
- **Toast**: thanh mảnh 1 dòng giữa mép trên (`top-3 left-1/2 -translate-x-1/2`, `max-w-sm`, `px-3 py-2`), vào 180ms / ra 160ms, tối đa 2 toast, tự ẩn sau 3s.
- **Bảo toàn**: RBAC 4 vai trò, `.word-page` nền trắng `#ffffff` chữ `#111827` trong Dark Mode, `.sidebar-logo` đảo trắng, Draw.io v0 không spinner, 0 request domain ngoài, 0 lỗi console/CSP, `lucide-react` `strokeWidth={1.75}`.

## 5. Nhịp nâng cấp Frontend cuối cùng (v4.1)

Chỉ Frontend + cấu hình static `drawio-offline` — **không sửa** logic bảo mật/RLS/API backend; không cài thêm UI/chart/animation library, không CDN/font ngoài.

- **Canvas-first DiagramStudio** (`pages/DiagramStudio.tsx`): full-height `-m-5 h-[calc(100vh-56px)]`, bỏ bảng lịch sử phiên bản dưới đáy canvas và dòng text kỹ thuật `Draw.io sẵn sàng · tin nhắn bị từ chối: 0`; header 1 hàng: title, segmented `Vẽ sơ đồ`/`Xem trực quan`, version pill `vN ▾` (popover lịch sử + `Tải lại canvas` + refresh), lint badge gọn (`Lint OK · 4 assets, 2 flows` / `N lỗi Lint`), `Lớp rủi ro`, toggle Inspector lưu `localStorage[vaa.diagramInspector]`, fullscreen, menu `XML ▾` 6 mục (`Tự dựng nháp DFD`, `Kiểm tra lỗi XML`, `Nạp file XML`, `Tải lại canvas`, `Xuất PNG`, `Xuất SVG`), 1 Primary `Lưu phiên bản`; draft suggestion bar khi v0 có assets/flows; error bar chỉ khi lỗi Lint.
- **Smart Inspector** (`components/diagram/DiagramInspector.tsx`): rộng 360px, 3 tab `Assets` / `Flows` / `Nạp K8s / VA`; Assets có search, zone filter 1 hàng dạng `<select>`, gom nhóm Zone thu/mở; list phẳng `divide-y` (không card viền trái màu, không chấm màu), row icon Slate + `asset_key` + badge severity + copy + dòng phụ `owner_team · component short label · tối đa 2 selector chips`; Flows list phẳng + verification badge; tab ingest 2 dropzone K8s/VA + summary gọn.
- **AssetDrawer / FlowDrawer** (`components/diagram/AssetDrawer.tsx`, `FlowDrawer.tsx`): header phẳng không box `border-l`; AssetDrawer thêm `Select` `Loại thành phần (Shape)` 7 `component_type` lưu vào `selectors.component_type`, ẩn `component_type` khỏi bảng Bộ chọn, nhãn tiếng Việt `Đội ngũ` / `Vòng đời` / `Bộ chọn` / `Cờ phơi nhiễm`, flags 2 cột gọn không sublabel snake_case; FlowDrawer nhãn tiếng Việt `Phương thức xác thực` / `Loại thao tác` / `Phân loại dữ liệu` / `Cắt ranh giới tin cậy` / `Có tham số object ID`; nút `Xem Findings của asset` điều hướng `#/projects/{pid}/findings?asset=<asset_key>`.
- **Thư viện offline** (`deploy/drawio/sac-threat-modeling.xml`; file legacy `sac-networks.xml` đã xoá ở nhịp hoàn thiện cuối): `SAC Architecture & DFD` 24 entries (20 component + 2 Trust Boundary + 2 Data Flow); `Kubernetes` là built-in library `kubernetes`, `Network 2018` (`network`) và `Cisco 19` (`cisco19`) là built-in. JSON trong `<mxlibrary>` được XML-escape (`&`→`&amp;`, `<`→`&lt;`, `>`→`&gt;`). `DrawioEmbed` seed 1 custom library trước khi load iframe: fetch same-origin `/drawio/sac-threat-modeling.xml`, ghi `localStorage["SAC Architecture & DFD"]` và IndexedDB DB `"database"` version 2 store `"files"` record `{title, data:text}`; sau đó mới set iframe `src`.
- **Draw.io offline selfhost**: image `jgraph/drawio:33.0.9` chạy `workerd` (không phải Tomcat), PreConfig sinh từ env `DRAWIO_CONFIG` JSON trong `deploy/docker-compose.yml`: tắt webfonts/AI/chat/AI clipboard/realtime/service worker/custom libraries/custom GitLab/export URL/modern lightbox, `defaultTheme:"kennedy"`, `defaultMode:"light"`, `defaultLibraries:"kubernetes"`, `defaultCustomLibraries:["LSAC%20DFD%20Standard","LNetworks"]`; sidebar có Scratchpad + SAC DFD Standard + Networks + Kubernetes + More shapes. `deploy/drawio/PreConfig.js`/`PostConfig.js` vẫn giữ để tương thích và cho backend test `test_drawio_preconfig_disables_cloud_and_ai_features`; `PostConfig.js` giữ shapes panel không tự ẩn khi app sidebar toggle (Draw.io responsive breakpoint).
- **Auto-layout DFD** (`lib/diagramDraft.ts`): `Tự dựng nháp DFD` tạo 4 zone EXTERNAL → DMZ → APP → DATA, frame Trust Boundary neutral Slate nét đứt, 7 `component_type` geometry (rectangle, firewall, K8s ingress icon, rounded service, capsule sidecar, cylinder data store, hexagon identity), nhãn `protocol · auth_mode`, flow nội bộ `#475569` / cross-TB `#2563eb` `strokeWidth=1.75`, `asset_key`/`flow_key` khớp đầu-cuối để linter pass; `buildDraftDrawioXml`, `applyRiskOverlay`, `computeAttackPath`.
- **Risk Overlay**: bật `Lớp rủi ro` tạm highlight Critical `#881337` / High `#e11d48` / Medium `#d97706` + ` · N findings`; tắt hoặc trước khi lưu tự khôi phục XML gốc sạch, không bao giờ lưu overlay vào DB.
- **Xem trực quan SVG + Attack Path** (`components/diagram/TopologyView.tsx`): pure React + SVG, 4 cột Trust Boundary neutral, `NodeShape` geometry theo 7 `component_type` (rect vuông góc, rounded box, capsule, cylinder, hexagon), node `data-component-type` + `asset_key` + `owner_team` + badge Critical/High/Medium + exposure flags muted, edge nội bộ `#475569` / cross-TB `#2563eb` / attack đỏ, toggle `Đường tấn công`, zoom +/−/Fit, kéo nền, click node mở AssetDrawer, highlight node/edge liên kết.
- **Xuất ảnh offline**: `Xuất PNG`/`Xuất SVG` qua postMessage Draw.io offline (`DrawioEmbed.exportImage`), trả file PNG/SVG hợp lệ, không gọi dịch vụ ngoài.
- **Micro-animations thuần CSS** (`styles/theme.css` + `hooks/useAnimatedPresence.ts`): 140–220ms, `cubic-bezier(0.16, 1, 0.3, 1)`; Modal 180ms, Drawer 220ms, dropdown/tooltip 140ms, Toast vào 180ms/ra 160ms, page/tab 160ms, accordion 200ms, KPI bars 320ms; `prefers-reduced-motion` tắt toàn bộ; `.page-enter` bỏ `both` để không tạo containing block làm hỏng fullscreen.
- **Sửa KPI & Toast**: 2 stacked bar `TM-Design vs VA-CVE` và `APP / Sidecar / Shared Base` dùng flex div `w-full` bắt đầu sát mép trái thẳng hàng nhãn; Toast viewport `fixed top-3 left-1/2 z-[60] w-full max-w-sm -translate-x-1/2` giữa mép trên, không che nút hành động Header/footer Modal.
- **Bảo toàn**: RBAC 4 vai trò, `.word-page` nền trắng `#ffffff` chữ `#111827` trong Dark Mode, `.sidebar-logo` đảo trắng, Draw.io v0 không spinner, 0 request domain ngoài, 0 lỗi console/CSP, `lucide-react` `strokeWidth={1.75}`.

## 6. Nhịp chỉnh chuẩn cuối — Flat theme, 7 component types, 3 thư viện offline, Toast top-center

Chỉ Frontend + cấu hình static `drawio-offline` — **không sửa** logic bảo mật/RLS/API backend; không cài thêm UI/chart/animation library, không CDN/font ngoài.

- **Flat theme Slate + Blue**: bỏ toàn bộ `border-l-[3px]` màu và chấm màu zone/team, pill xám; Inspector/AssetDrawer/FlowDrawer dùng list phẳng `divide-y` viền `1px solid var(--border-subtle)`, hover `#f8fafc` / dark `#1e293b`; zone filter 1 hàng dạng `<select data-testid="zone-filter-select">`; icon Slate `#475569`.
- **7 `component_type` OWASP/STRIDE** (`lib/diagramDraft.ts`): `external_entity` (rectangle `rounded=0`), `firewall_waf` (`mxgraph.networks.firewall`), `ingress_gateway` (`mxgraph.kubernetes.icon2;prIcon=ing`), `service_workload` (`rounded=1;arcSize=18`), `sidecar_worker` (`rounded=1;arcSize=50`), `data_store` (`cylinder3` + `html=1`), `identity_auth` (`hexagon`); suy luận mặc định theo zone/key; AssetDrawer + modal `+ Thêm Asset` có `Select` `Loại thành phần (Shape)` lưu `selectors.component_type`; `formatSelectorChips` ẩn `component_type`.
- **3 thư viện offline**: `SAC DFD Standard` (9 entries), `Kubernetes` (built-in `kubernetes`), `Networks` (custom local 5 entries dùng shape built-in `mxgraph.networks.*`); `DRAWIO_CONFIG` + `PreConfig.js` + `DrawioEmbed` seed đủ 2 custom library; `PostConfig.js` giữ shapes panel khi app sidebar toggle.
- **Toast top-center**: `fixed top-3 left-1/2 z-[60] flex w-full max-w-sm -translate-x-1/2 flex-col items-center gap-1.5`; tối đa 2 toast, tự ẩn 3s, không đè nút `Xuất báo cáo ▾`.
- **Kiểm thử**: Frontend `15 files / 73 tests` (mới/cập nhật `diagramDraft.test.ts` 6, `DiagramStudio.test.tsx` 7, `Toast.test.tsx` 3, `DrawioEmbed.test.tsx` 6); Backend `843 passed`; Live Chromium `55/55 checks`, 0 console error / 0 CSP / 0 external request / 0 HTTP lỗi; ảnh nghiệm thu mới `/tmp/verify_3/01-diagram-studio.png`, `02-asset-drawer.png`, `03-visual-topology.png`, `04-kpi-toast.png`.

## 7. Nhịp sửa lỗi nghiệm thu — 20 component_type, thư viện offline phong phú, geometry an toàn

Chỉ Frontend + cấu hình static `drawio-offline` — **không sửa** backend/RLS/API; giữ 100% offline / 0 external request / 0 CSP violation; không cài thêm thư viện ngoài.

- **Catalog 20 `component_type` chuẩn chia 5 nhóm** (`lib/diagramDraft.ts`): `external_user`, `client_app`, `external_saas` (Người dùng & Biên ngoài); `firewall`, `waf_proxy`, `load_balancer`, `ingress_gateway`, `bastion_vpn` (Mạng & Bảo mật biên); `web_app`, `service_api`, `k8s_workload`, `sidecar_worker`, `vm_host` (Tính toán & Ứng dụng); `database`, `cache`, `message_queue`, `storage_nas` (Dữ liệu & Hàng đợi); `identity_sso`, `vault_kms`, `siem_logging` (Định danh & Bảo mật vận hành). Alias 7 key cũ: `external_entity→external_user`, `firewall_waf→firewall`, `service_workload→service_api`, `data_store→database`, `identity_auth→identity_sso`, `ingress_gateway`, `sidecar_worker`; `resolveComponentType` + `componentTypeOptions()` + `Select` hỗ trợ `<optgroup>` 5 nhóm / 20 option; `AssetDrawer` + modal `+ Thêm Asset` lưu `selectors.component_type`, mặc định `service_api`; `assetIcon` map đủ 20 icon lucide `strokeWidth={1.75}`.
- **Thư viện offline phong phú**: `deploy/drawio/sac-threat-modeling.xml` regenerate 24 entries (`SAC Architecture & DFD`: 20 component + `Trust Boundary (Zone)` + `Trust Boundary (VPC)` + `Data Flow (Internal)` + `Data Flow (Cross-TB)`), JSON trong `<mxlibrary>` XML-escape; bỏ custom `Networks` 5 shape tự chế (file `sac-networks.xml` đã xoá ở nhịp hoàn thiện cuối). Built-in thật trong `jgraph/drawio:33.0.9`: `kubernetes` (Kubernetes), `network` (Network 2018), `cisco19` (Cisco 19); More shapes có `c4`, `dfd`, `threatModeling`, `vvd`, `aws4`, `azure2`, `gcp2`, `general`, `flowchart`, `arrows2`, `rack`. `DRAWIO_CONFIG` + `PreConfig.js`: `defaultLibraries:"kubernetes;network;cisco19"`, `defaultCustomLibraries:["LSAC%20Architecture%20%26%20DFD"]`; `DrawioEmbed` seed 1 custom library vào `localStorage["SAC Architecture & DFD"]` + IndexedDB DB `"database"` v2 store `"files"`; `PostConfig.js` giữ shapes panel khi app sidebar toggle.
- **Draw.io draft geometry an toàn** (`buildDraftDrawioXml`): chỉ vẽ zone có asset; `COL_W=300`, `ZONE_GAP_X=180`, node width 240/260, cylinder 240×96 style `size=14;spacingTop=16;spacingLeft=10;spacingRight=10`, icon `labelBelow` chiếm `height+52`, `NODE_GAP_Y=48`; edge `orthogonalEdgeStyle;rounded=1;jettySize=auto;labelBackgroundColor=#ffffff;labelBorderColor=#e2e8f0;spacing=4;fontSize=11`; flow adjacent forward exit right/entry left; flow same-column/skip/backward route qua top corridor với lane offset `+60` trong gap, entry/exit `0.3` (tránh cắt nhãn adjacent), label geometry `x` đặt trên corridor; không còn đường dọc xuyên node.
- **SVG topology geometry an toàn** (`TopologyView.tsx`): `TOPOLOGY_GEOMETRY` PAD 24, COL_W 300, ZONE_GAP 160 (sau nhịp sửa 4 lỗi hiển thị nâng lên 240 — xem mục 8), NODE_W 240, BEVEL_NODE_W 260, NODE_H 104, CYLINDER_H 124, ROW_GAP 28, BEVEL 16, RIM_H 18, TOP_CORRIDOR_BASE 24, STEP 22, ZONE_TOP_BASE 64, RIGHT_PAD 80; `safeInsetsFor` + `data-safe-top/right/bottom/left`; 9 `shapeKind` (rect/rounded/cloud/bevel/capsule/cylinder/queue/cache/monitor); chỉ render active zones; edge adjacent qua gap giữa zone, skip/backward qua corridor trên, same-column chuyển sang đường chữ C sát cột ở mục 8; label pill trắng đục `#ffffff` viền `#e2e8f0` render ở layer trên tất cả path (không bị đường cắt), truncate theo safe area; label dimmed vẫn nền trắng đục, text mờ 0.55; node button có `data-component-type`, `data-safe-*`.
- **Kiểm thử**: Frontend `16 files / 79 tests` — `diagramDraft.test.ts` 9 (20 type/5 nhóm/7 alias, geometry 20 type, 9 asset collision-free, skip/same-column corridor, empty zone, risk overlay, attack path), `VisualTopology.test.tsx` 3 (10 node safe insets/no overlap/corridor, empty zone hidden, attack toggle), `DiagramStudio.test.tsx` 7 (optgroup 5/20 option, service_api/database/identity_sso), `Toast.test.tsx` 3, `DrawioEmbed.test.tsx` 6; Backend `843 passed`; Live Chromium `57/57 checks`, 0 console error / 0 CSP / 0 external request / 0 HTTP lỗi. Check mới: `visual_topology_geometry_no_overlap` (node/text/label/label-zone/label-label), `diagram_draft_geometry_no_overlap` (node overlap, min vertical gap ≥48, zone gap ≥460, edge pill), library `SAC Architecture & DFD` 24 entries + headings `Kubernetes`, `Network 2018`, `Cisco 19`.
- **Ảnh nghiệm thu**: `/tmp/verify_3/01-diagram-studio.png` (60% zoom, 10 node, sidebar 24 shape + Kubernetes/Cisco 19), `02-asset-drawer.png` (Select 20 option/5 nhóm), `03-visual-topology.png` (10 node, Attack Path `7 node · 6 luồng`), `04-kpi-toast.png`.

## 8. Nhịp sửa 4 lỗi hiển thị (v4.1)

Chỉ Frontend + cấu hình static `drawio-offline` — **không sửa** backend/RLS/API/security logic; giữ 100% offline / 0 external request / 0 CSP violation; không cài thêm thư viện ngoài.

- **Bỏ routing “cột ăng-ten” cho luồng cùng cột — thay bằng đường chữ C sát cột** (`lib/diagramDraft.ts` + `components/diagram/TopologyView.tsx`):
  - `ZONE_GAP_X = 240` / `TOPOLOGY_GEOMETRY.ZONE_GAP = 240`, `SAME_LANE_OFFSET = 58`, `SAME_LANE_STEP = 28`, `CROSS_LANE_OFFSET = 120`.
  - Luồng same-column đi ra cạnh trái/phải node, xuống/ngược lên theo `laneX` riêng nằm sát cột (tối đa 2 lane mỗi bên; flow ngắn dùng lane trong, flow dài dùng lane ngoài), vào cạnh trái/phải node đích; 2 waypoint `(laneX, exitY)` và `(laneX, entryY)`; exit/entry fraction `0.25..0.75` theo source/target; **không còn** corridor trên cho same-column.
  - Luồng liên cột forward đi qua khe sạch giữa 2 zone (`CROSS_LANE_OFFSET = 120`), nhãn đặt giữa đoạn dọc; skip/backward vẫn dùng top corridor; `frameTop = 64 + corridorRouting.length * 22`.
  - Nhãn mọi luồng có hộp bao ước lượng (`label.length * 5.6 + 16`, cao 18, margin 4) và được đẩy ±24/48/72 trong miền hợp lệ để **không chồng nhãn**; label geometry `x` tính lại theo `labelY`; label pill trắng đục `#ffffff` viền `#e2e8f0`, render lớp trên tất cả path.
  - **Hover highlight** trong `Xem trực quan`: hover dây hoặc nhãn làm sáng dây đó (`strokeWidth 3.2`, opacity 1), 2 node đầu-cuối opacity 1, các dây khác opacity 0.15, nhãn khác opacity 0.3, node ngoài endpoint opacity 0.35; `data-hovered="true"`; pointer-events `stroke`/`all`.
- **Cấm chồng nhãn Draw.io + live check `drawio_labels_no_overlap`**: thuật toán đặt tọa độ nhãn trong `buildDraftDrawioXml` dùng hộp bao riêng, đẩy nhãn theo trục Y trong miền hợp lệ; live check đo bounding box 9 nhãn trong iframe Draw.io, yêu cầu `labelOverlaps === 0` và `zoneOverlaps === 0` (4 zone).
- **Khóa `aspect=fixed` cho toàn bộ icon/shape đồ họa**: 10 icon types (`firewall`, `waf_proxy`, `load_balancer`, `ingress_gateway`, `bastion_vpn`, `web_app`, `k8s_workload`, `vm_host`, `vault_kms`, `siem_logging`) có `minWidth: 72`, `minHeight: 64`; `NET_BASE` và `K8S_BASE` đều thêm `aspect=fixed;`; `deploy/drawio/sac-threat-modeling.xml` regenerate 24 entries với icon `w=72, h=64`, `aspect=fixed`; live check `drawio_icon_aspect_fixed` xác nhận `waf-edge` tỷ lệ width/height `<= 1.5` và không bị dẹt.
- **Bỏ `<rect>`/boxShadow hồng sau node Attack Path — highlight ôm đúng shape**: `NodeShape` nhận prop `attack` → fill `#fff1f2`, stroke `#e11d48`, `strokeWidth 2.5`, `filter: drop-shadow(0 0 6px rgba(225,29,72,0.28))` trực tiếp trên path/polygon/rect của từng shape (bevel, cylinder, rounded, queue, capsule, rect); bỏ hoàn toàn `boxShadow` attack trên button; node button thêm `data-zone`.
- **Kiểm thử**:
  - Frontend `16 files / 81 tests` — `diagramDraft.test.ts` 10 (thêm test 5 same-column flows, lane separation `>= 28px`, waypoints `y > zoneTop`, `waf-edge` `aspect=fixed`), `VisualTopology.test.tsx` 4 (thêm test 5 same-column C-shape, lane separation, hover highlight, attack shape fill/stroke, không boxShadow); `npm run build` sạch (`index-CxHQ4mvJ.js`).
  - Backend `843 passed, 1 warning` (không đổi code backend).
  - Live Chromium `63/63 checks`, 0 console error / 0 CSP / 0 external request / 0 HTTP lỗi; check mới: `drawio_icon_aspect_fixed`, `drawio_same_column_c_routing` (5 same-column, 0 above zone, 2 waypoints, min lane gap `>= 28`), `drawio_labels_no_overlap`, `visual_topology_same_column_c_routing`, `visual_topology_attack_shape_highlight` (0 boxShadow, 0 shape mismatch), `visual_topology_hover_highlight`.
- **Ảnh nghiệm thu mới**: `/tmp/verify_3/01-diagram-studio.png` (55% zoom, 10 node, C-shape lanes, nhãn trong khe, icon 72×64), `02-asset-drawer.png`, `03-visual-topology.png` (56% scale, 10 node, Attack Path `7 node · 6 luồng`, highlight ôm đúng shape), `04-kpi-toast.png`.

## 9. Nhịp hoàn thiện cuối — Visual Craft Polish + Code Modularization (v4.1)

Chỉ Frontend + cấu hình static `drawio-offline` — **không sửa** backend/RLS/API/security logic; giữ 100% offline / 0 external request / 0 CSP violation; không cài thêm UI/chart/animation library, không CDN/font ngoài.

### 9.1 Visual tokens & typography

- **Theme tokens tập trung** (`frontend/src/lib/diagram/themeTokens.ts`): `DIAGRAM_FONT = '"Inter Variable", Inter, system-ui, sans-serif'`, `DIAGRAM_MONO_FONT`, `DIAGRAM_COLORS`, `DIAGRAM_RADII`, `DIAGRAM_TYPOGRAPHY`, `DIAGRAM_METRICS`, `safeInsetsFor`, `estimateLabelWidth`, và các builder style Draw.io (`DRAWIO_BOX_BASE`, `DRAWIO_BOX_BLUE`, `DRAWIO_NET_BASE`, `DRAWIO_K8S_BASE`, `DRAWIO_CYLINDER_BASE`, `DRAWIO_ZONE_STYLE`, `DRAWIO_EDGE_BASE`).
- **Bo góc thống nhất**: zone `10` (`absoluteArcSize=1;arcSize=10`, SVG `rx=10`); external entity vuông `rounded=0` (SVG `rx=2`); service/web/k8s/cache/message_queue/vm_host `arcSize=8` (SVG `rx=8`); sidecar `arcSize=12;double=1` (SVG `rx=12`, bỏ capsule); cylinder `size=12;spacingTop=16` (SVG rim `14`, `ry=8`); bevel/identity/icon `aspect=fixed;spacingTop=8;absoluteArcSize=1;arcSize=8` (SVG bevel `12`); edge label pill `rx=5`.
- **Typography**: zone title `11/700/0.06em` `#475569` (dark `#cbd5e1`); node name `13.5/600` `#0f172a` (dark `#f8fafc`); node subline `11.5/400` `#475569` (dark `#94a3b8`); node meta `10.5/500`; edge label `11/500`; Draw.io zone title + count badge dùng HTML label; asset label HTML `asset_key` + `owner_team · shortLabel`.
- **Edge label & attack**: pill nền `#ffffff`, viền `#cbd5e1`, chữ `#334155`, `rounded=1;spacing=4`; attack label `#fff1f2` / `#fda4af` / `#be123c`; node attack fill `#fff1f2`, stroke `#e11d48`, `strokeWidth 2.5`, drop-shadow; node ngoài đường tấn công `opacity-60`.
- **Theme CSS**: thêm token `--diagram-zone-bg`, `--diagram-zone-border`, `--diagram-zone-title`, `--diagram-zone-badge-bg`, `--diagram-node-name`, `--diagram-node-sub`, `--diagram-node-meta` cho Light/Dark.

### 9.2 Shared layout & routing (Draw.io + SVG)

- **`layout.ts`**: một `layoutDiagram(assets, flows, variant: "drawio" | "svg")` dùng chung cho cả Draw.io draft và SVG topology; chỉ vẽ active zone; Draw.io dùng `meta.minHeight` + `LABEL_RESERVE=52` cho icon label-below, SVG dùng `meta.svgHeight`; `DRAWIO_ROW_GAP=48` (giữ `minVerticalGap >= 48`) và `ROW_GAP=28` cho SVG; `ZONE_GAP=240`, `COL_W=300`, `NODE_W=240`, `BEVEL_NODE_W=260`, `NODE_H=104`, `CYLINDER_H=124`.
- **`routing.ts`**: phân loại forward / same-column / corridor; same-column đường chữ C sát cột (tối đa 2 lane/bên, `SAME_LANE_OFFSET=58`, `SAME_LANE_STEP=28`, lane gap `>=28`); **port separation** `PORT_MIN_GAP=20` (span `0.36..0.84`, sort theo centerY của đầu còn lại) khi `>=2` flow cùng cạnh node; nhãn cross-column đặt giữa khe `(zoneA.right + zoneB.left) / 2`, clamp theo `ZONE_GAP - 2*LABEL_GAP_MARGIN`; nhãn same-column clamp trong khe; label collision đẩy `±24/48/72`; `RoutedEdge` giữ `exitX/exitY/entryX/entryY`, waypoints, `labelX/labelY/labelWidth/labelMaxWidth/labelFraction`.
- **`draftXml.ts`**: `buildDraftDrawioXml` dùng layout + routing; zone frame HTML title + count badge; asset label HTML; flow style `DRAWIO_EDGE_BASE` + exit/entry fractions + waypoints; `applyRiskOverlay` + `computeAttackPath` tách sang `riskOverlay.ts`.

### 9.3 Catalog & thư viện offline

- **`catalog.ts`**: 20 `component_type`, 5 nhóm, 7 alias; metadata shape cập nhật theo token mới (external `rounded=0`; service/web/k8s/cache/queue/vm `arcSize=8`; cache `dashed=1;dashPattern=6 4`; queue `shape=process`; sidecar `arcSize=12;double=1`; cylinder `size=12;spacingTop=16`; identity hexagon `spacingTop=8;absoluteArcSize=1;arcSize=8`; icon `aspect=fixed;spacingTop=8;arcSize=8`); bỏ `cloud`/`capsule` khỏi `ComponentShapeKind`.
- **`deploy/drawio/sac-threat-modeling.xml`**: regenerate 24 entries, 18,734 bytes, icon `72×64`, `aspect=fixed`, radius/font/spacing mới, zone `arcSize=10`, cylinder `size=12`, sidecar `arcSize=12;double=1`; JSON trong `<mxlibrary>` XML-escape đúng cả attribute nội bộ (`style`/`label`/`flow_key` → `&quot;`/`&amp;`/`&lt;`/`&gt;`), toàn bộ 24 inner XML parse hợp lệ và render đủ 24 thumbnail. **Xoá `deploy/drawio/sac-networks.xml`** (không còn file legacy).

### 9.4 Code Modularization

- **`frontend/src/lib/diagram/`**: `themeTokens.ts` 106, `catalog.ts` 499, `helpers.ts` 177, `layout.ts` 131, `routing.ts` 381, `draftXml.ts` 61, `riskOverlay.ts` 93, `forms.ts` 33, `index.ts` 8; `lib/diagramDraft.ts` còn 1 dòng re-export `export * from "./diagram";`.
- **`frontend/src/components/diagram/`**: `TopologyView.tsx` 311 (container, export `TOPOLOGY_GEOMETRY = DIAGRAM_METRICS`), `TopologyNode.tsx` 260, `TopologyZoneFrame.tsx` 45, `TopologyEdge.tsx` 139; `DiagramInspector.tsx` 96 + `InspectorAssetsTab.tsx` 244 + `InspectorFlowsTab.tsx` 158 + `InspectorIngestTab.tsx` 135 + `FileDropzone.tsx` 64 + `useCopy.ts` 22; `AssetDrawer.tsx` 219 + `AssetDrawerSections.tsx` 191 + `assetDrawerUtils.ts` 47; `FlowDrawer.tsx` 238; `VersionHistoryPopover.tsx` 127; `XmlMenu.tsx` 124; `DiagramStudioHeader.tsx` 194; `DiagramModals.tsx` 218; `LintErrorBar.tsx` 49; `DraftSuggestBar.tsx` 39; `assetIcon.tsx` 51.
- **Hooks & page**: `hooks/useDiagramRegistry.ts` 196 (assets/flows/findings/diagrams/loading/busy/k8s/va + add/ingest), `hooks/useDiagramCanvas.ts` 348 (drawioRef, XML/lint/ready/overlay/mode + lint/save/draft/overlay/load/export handlers), `pages/DiagramStudio.tsx` 283 (compose hooks + UI state + JSX).
- **UI polish**: `AssetDrawer` bỏ dòng "Lọc sẵn theo asset_key", đổi nhãn `Loại thành phần`, linked flows badge cố định `w-20/w-16/w-14` + `pb-2`; `Toast.tsx` 72 dòng, viewport `top-2 gap-1.5`, card `px-3 py-1.5 text-[12.5px]`.
- **Tổng LOC production** (không gồm test): `lib/diagram` 1,489 + `diagramDraft.ts` 1 + `components/diagram` 2,971 + hooks 544 + `DiagramStudio.tsx` 283 + `Toast.tsx` 72 = **5,360 dòng**; file lớn nhất là data catalog `catalog.ts` 499 và routing `routing.ts` 381.

### 9.5 Kiểm thử & nghiệm thu

- **Frontend**: `npm run build` sạch (`index-D59LgFKv.js`, `index-Sif9AR2J.css`); `npm test` **16 files / 83 tests** — `diagramDraft.test.ts` 11 (thêm test port separation + nhãn giữa khe + zone title có `·` và không dính số; cập nhật style/font/radius mới), `VisualTopology.test.tsx` 5 (thêm port separation + nhãn giữa khe; zone rx 10, node 13.5/600, sub 11.5/400, sidecar rx 12 double rect, queue vertical bars, label rx 5/11/500, attack dim opacity-60), `Toast.test.tsx` 3 (`top-2`/`py-1.5`).
- **Backend**: `843 passed, 1 warning` (không đổi code backend).
- **Live Chromium**: `65/65 checks`, 0 console error / 0 CSP / 0 external request / 0 HTTP lỗi; cập nhật assertion `diagram_draft_lint_save_clean` (sidecar `arcSize=12;double=1`, cylinder `size=12`, edge label `#cbd5e1`/`#334155`), `diagram_draft_geometry_no_overlap` (`minVerticalGap >= 48`), `toast_top_center`/`kpi_toast_centered_no_overlap` (`top-2`, đo `top=7` do `html font-size: 13.5px` → `0.5rem = 6.75px`, range `6..20`); 2 check mới: `drawio_sac_library_rendered` (DOM iframe: nhóm `SAC Architecture & DFD` có đủ 24 `.geItem` với `width>0 && height>0`) và `drawio_zone_titles_clean` (text canvas khớp `EXTERNAL · 1`, `DMZ · 2`, `APP · 5`, `DATA · 2`, không khớp `EXTERNAL1`/`DMZ2`/`APP5`/`DATA2`).
- **Ảnh nghiệm thu mới**: `/tmp/verify_3/01-diagram-studio.png` (Vẽ sơ đồ, 10 node, 9 flow, port separation, nhãn pill), `03-visual-topology.png` (Xem trực quan, 10 node + Attack Path `7 node · 6 luồng`), `02-asset-drawer.png` (AssetDrawer, `Loại thành phần`, linked flows badge thẳng hàng), `05-kpi-dashboard.png` (KPI Dashboard + toast top-center).

## 10. Ghi chú vận hành

- `scripts/verify_1c_live.mjs` và `scripts/verify_2_live.mjs` là script lịch sử của M1C/M2 (realm 5 vai trò cũ); với realm 4 vai trò hiện tại dùng `scripts/verify_3_live.mjs`.
- Keycloak demo users: `va-lead`, `va-engineer`, `dev-infra`, `sac-admin` (mật khẩu `Demo@12345`). Realm import chỉ chạy khi container Keycloak khởi động mới → khi đổi realm cần `docker compose ... up -d --force-recreate keycloak`.
- AI mặc định tắt (`SAC_AI_PROVIDER=disabled`); muốn bật Phase 2 đặt `enterprise_zdr` + endpoint ZDR đã ký hợp đồng Zero Data Retention.
- Migration 0004 tự backfill dữ liệu cũ (role membership, ACCEPT findings/snapshots) và an toàn khi chạy lại trên DB đã có dữ liệu nhờ tạm tắt FORCE RLS + append-only trigger trong transaction.
