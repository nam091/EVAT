# Milestone 1B — Core Engines + Lifecycle + Jira + Excel 6 sheet

Tài liệu này tổng hợp: (1) migration `0002_m1b_engines`, (2) các domain engine thuần, (3) adapters & services, (4) API endpoints mới, (5) cơ chế bảo mật/SoD đã cưỡng chế, (6) kết quả kiểm thử.

## 1. Migration `0002_m1b_engines` (down_revision `0001_initial`)

### Thay đổi bảng hiện có

| Bảng | Thay đổi |
| :--- | :--- |
| `projects` | Thêm `last_k8s_analysis jsonb` (kết quả phân tích K8s đã chuẩn hóa — không chứa annotation thô) và `last_k8s_ingested_at timestamptz` để VA correlator dùng lại topology/sidecar/shared-base của lần scan K8s gần nhất |
| `findings` | Đổi tên `evidence` → `evidence_summary`; thêm `target_key text` + index `ix_findings_project_target_key (project_id, target_key)`; thêm `jira_pushed_at timestamptz`. Metadata truy vấn được (`rule_id`, `target_key`, `title`, `evidence_summary`, `recommendation`) hiển thị cho DEV_INFRA/RISK_OWNER; các cột `sac_exploit_notes_enc`, `va_raw_evidence_enc`, `dek_wrapped` vẫn bị ẩn/không giải mã cho các vai trò này |
| Trigger `sac_findings_guard()` | Cập nhật tham chiếu `NEW.evidence_summary`; bổ sung `target_key` và `jira_pushed_at` vào danh sách bất biến với DEV_INFRA/RISK_OWNER (DEV chỉ được đổi `status` ≤ `READY_FOR_RETEST`; Risk Owner chỉ được đổi `disposition` + `risk_acceptance_review_date`) |

### Bảng mới (đều có `(tenant_id, project_id)`, FK tổ hợp tới `projects(tenant_id, project_id)`, ENABLE + FORCE RLS)

| Bảng | Khóa chính | Cột chính & ràng buộc |
| :--- | :--- | :--- |
| `project_memberships` | `(project_id, user_subject)` | `tenant_id`, `role` CHECK ∈ {SECURITY_AUDITOR, RISK_OWNER, SAC_LEAD, SAC_ENGINEER, DEV_INFRA} (**không có PLATFORM_ADMIN**), `granted_by`, `created_at`; index `(tenant_id, user_subject)` |
| `unmapped_va_queue` | `unmapped_id uuid` | unique `(project_id, unmapped_target)`, `target_kind` (IMAGE\|HOST), `total_findings`, `severity_breakdown jsonb`, `sample_cves jsonb`, `records jsonb`, `status` (OPEN\|BOUND\|IGNORED), `bound_asset_key`, `bound_owner_type`, `bound_by`, `bound_at`, trigger `sac_touch_updated_at` |

### RLS policy cho 2 bảng mới (chỉ áp cho `sac_app_user`)

| Bảng | SELECT | INSERT | UPDATE | DELETE |
| :--- | :--- | :--- | :--- | :--- |
| `project_memberships` | Chính subject của mình (chỉ 5 vai trò được làm member, **PLATFORM_ADMIN không đọc được kể cả khi trùng subject**); Auditor đọc toàn tenant; SAC đọc theo `sac_project_allowed(project_id)` | SAC (subject = chính mình hoặc project đã được phép) | SAC (theo project allowlist) | SAC (theo project allowlist) |
| `unmapped_va_queue` | 5 vai trò đọc (tenant + project allowlist) | SAC | SAC | SAC |

### Cơ chế membership (giải quyết quyền truy cập ngay sau `POST /projects`)

- `POST /projects` (SAC) insert project bằng Core INSERT (không RETURNING) + insert `project_memberships` cho chính creator trong cùng transaction.
- `rls_session` gọi `merge_membership_scope`: sau khi set `app.current_subject`, truy vấn `project_memberships WHERE user_subject = :subject` (RLS chỉ lộ đúng dòng của chính subject trong tenant hiện tại) và mở rộng `app.allowed_project_ids` bằng các project đó. Token allowlist không bị nới; `PLATFORM_ADMIN` bị loại trừ tường minh; cross-tenant bị chặn bởi `tenant_id = sac_current_tenant()`.
- `has_project_access` (deps) kiểm tra token scope HOẶC membership row; `get_scoped_project` trả 403 nếu không có quyền, 404 nếu RLS không thấy.
- API quản lý member: `GET/POST /projects/{project_id}/members`, `DELETE /projects/{project_id}/members/{user_subject}` (ghi chỉ SAC; audit `project.member_added` / `project.member_removed`).

## 2. Domain Engines thuần (`backend/app/engines/`, không import adapters/api)

| Module | Nội dung |
| :--- | :--- |
| `fingerprint.py` | `make_fingerprint(*parts)` = SHA-256 đầy đủ **64 hex** (không cắt ngắn), chuẩn hóa lowercase/strip, nối bằng `\|` |
| `common.py`, `defaults.py` | `strip_image_tag`, bộ ownership rules mặc định (sidecar images/container names, shared base images, owner teams) + `normalize_ownership_rules` |
| `drawio_linter.py` | Hỗ trợ XML thường và nén (base64 + raw deflate + URL-encode). Mã lỗi: `INVALID_XML`, `NO_GRAPH`, `BAD_ASSET_KEY`, `DUPLICATE_ASSET_KEY`, `ORPHAN_ASSET`, `DANGLING_EDGE`, `BAD_FLOW_KEY`, `FLOW_REF_MISSING`, `FLOW_ENDPOINT_NO_ASSET_KEY`, `FLOW_ENDPOINT_MISMATCH`, `DUPLICATE_FLOW_KEY`, `UNREGISTERED_FLOW`, `MISSING_FLOW_KEY`; cảnh báo `[UNPLOTTED_ASSET]`/`[UNPLOTTED_FLOW]` |
| `k8s_analyzer.py` | Real-link tracing Ingress → Service.spec.selector → Workload; matching 5 tầng (k8s_workload → k8s_service → k8s_labels → image_repos non-shared → fqdns); chỉ xuất cờ boolean đã chuẩn hóa (không raw annotation); NetworkPolicy đánh giá đầy đủ `matchLabels` + `matchExpressions` (In/NotIn/Exists/DoesNotExist) và phát hiện `ingress: [{}]` / `egress: [{}]` → `has_overly_permissive_netpol`; RBAC sâu (cluster-admin, wildcard, secrets, pods/exec, escalate/bind/impersonate) |
| `rule_engine.py` + `rule_packs/cis_tcvn_11930.yaml` | R1–R8 + R6-SNIPPET (1 finding/Ingress, dedup) + R7 + rule packs cấu hình YAML: TCVN 11930:2017 (A.9.2.1, A.9.4.1, A.10.1.1, A.12.4.1) và CIS Kubernetes (5.2.1, 5.2.4, 5.1.3, 5.3.2). Cơ chế 3 trạng thái: UNKNOWN → câu hỏi co-modeling (không tạo Jira), VERIFIED_FALSE → finding TM-Design, VERIFIED_TRUE → passed control. Không false positive cho PUBLIC_AUTH_ENDPOINT (R5b) và WEBHOOK_SIGNATURE (R5c) |
| `va_correlator.py` | Phân loại APP / INFRA_SIDECAR / SHARED_BASE; sidecar & shared-base gộp 1 finding gốc + liên kết N–N `finding_affected_assets` tới mọi asset bị ảnh hưởng; VEX NOT_AFFECTED/FIXED → `SUPPRESSED_BY_VEX` (không vào Unmapped Queue, không đẩy Jira); record không khớp → nhóm theo image/host cho Unmapped Queue (severity breakdown + sample CVEs + records) |
| `lifecycle.py` | `resolve_status_for_incoming` (dedup theo fingerprint: không mở lại CLOSED, giữ trạng thái khi incoming suppressed, mở lại SUPPRESSED_BY_VEX/PENDING_DECOMMISSION/OBSOLETE khi incoming active); `compute_decommission_plan` N–N (asset vắng mặt → PENDING_DECOMMISSION; finding chỉ PENDING_DECOMMISSION khi **tất cả** asset liên quan không còn ACTIVE; asset quay lại → reactivate + finding reopen); `build_snapshot_bundle` + `canonical_bundle_bytes` (Immutable Snapshot dùng chung cho risk-acceptance) |

## 3. Adapters, Ports & Services

- `ports/issue_tracker.py`: thêm `IssueTrackerError` (export ở `ports/__init__.py`).
- `adapters/va_csv.py`: `CsvVaIngestor` (cột `cve_id`/`finding_id`, `severity`, `image_repo`/`image`, `host`/`fqdn`/`ip`, `vex_status`, `title`).
- `adapters/jira.py`: `JiraAdapter` REST API v2 (Basic auth): `POST /rest/api/2/issue`, transitions + comment, `GET /rest/api/2/issue/{key}`, `health`; lỗi HTTP/transport → `IssueTrackerError`.
- `adapters/excel_exporter.py`: `Excel6SheetExporter` xuất đúng 6 sheet: `01_Asset_Flow_Registry`, `02_Design_Threats`, `03_Correlated_VA_Findings`, `04_Unmapped_Queue`, `05_Comodeling_Questions`, `06_VEX_Suppressed`; freeze panes, auto-filter, fill theo severity, data validation cột "Dev Accepted?".
- `core/config.py`: thêm `SAC_JIRA_BASE_URL`, `SAC_JIRA_EMAIL`, `SAC_JIRA_API_TOKEN`, `SAC_JIRA_PROJECT_KEY` (mặc định `SAC`), `SAC_JIRA_WEBHOOK_SECRET`.
- `adapters/__init__.py`: `build_va_ingestor`, `build_report_exporter`, `build_issue_tracker` (trả `None` nếu Jira chưa cấu hình).
- `core/container.py`: `Container` có thêm `va_ingestor`, `report_exporter`, `issue_tracker: IIssueTracker | None`.
- `core/crypto.py`: `EnvelopeCipher.reencrypt_column(...)` — mã hóa lại 1 cột bằng **DEK hiện có của row** + **nonce 96-bit mới**, AAD giữ nguyên theo cột; cột còn lại chia sẻ `dek_wrapped` không bị đụng tới và vẫn giải mã được.
- `services/findings_service.py`: `upsert_findings` dedup theo fingerprint đầy đủ; cập nhật metadata; union liên kết N–N (không xóa liên kết cũ); áp dụng `resolve_status_for_incoming`.
- `services/ingestion_service.py`: `run_k8s_ingestion` (analyze → rule engine → cập nhật `exposure_flags` → upsert findings → decommission N–N → lưu `last_k8s_analysis`), `evaluate_rules_for_project`, `get_comodeling_questions`.
- `services/va_service.py`: `run_va_ingestion` (correlate → upsert correlated + suppressed → upsert Unmapped Queue), `bulk_bind_unmapped` (cập nhật selector `image_repos`/`ips`/`fqdns` trên asset để lần scan sau tự map, tạo finding từ records, đánh dấu BOUND).
- `services/jira_service.py`: `sync_findings_to_jira` (chỉ finding chưa có `jira_issue_key`, bỏ qua SUPPRESSED_BY_VEX/PENDING_DECOMMISSION/OBSOLETE; description chứa fingerprint/rule/target/evidence/recommendation + ghi chú cap `READY_FOR_RETEST`, **không bao giờ chứa exploit notes/raw evidence**), `handle_jira_webhook` (map trạng thái Jira → OPEN/IN_PROGRESS/READY_FOR_RETEST; **mọi trạng thái đóng Done/Closed/Resolved/Completed/Won't Do/Cancelled đều bị từ chối** `closing_status_rejected`; finding đã CLOSED/SUPPRESSED_BY_VEX/PENDING_DECOMMISSION/OBSOLETE không bị hạ trạng thái `finding_finalized`; comment chỉ ghi audit).
- `services/report_service.py`: `build_report_bundle` (lint diagram mới nhất để đánh dấu `on_diagram`, chạy rule engine lấy câu hỏi co-modeling, gom assets/flows/findings/unmapped/VEX suppressed).

## 4. API endpoints mới

| Method & Path | Vai trò | Mô tả |
| :--- | :--- | :--- |
| `POST /api/v1/projects/{pid}/ingest/k8s` | SAC | Nhận JSON collector (`sanitized`, `clusterrolebindings`, `rbac_roles` — dạng List wrapper hoặc mảng), chạy analyzer + rule engine + decommission; audit `k8s.ingested` |
| `POST /api/v1/projects/{pid}/ingest/va` | SAC | Nhận `csv_text`, correlate VA/VEX, cập nhật Unmapped Queue; audit `va.ingested` |
| `POST /api/v1/projects/{pid}/rules/evaluate` | SAC | Chạy lại rule engine trên assets/flows hiện có (dùng `exposure_flags` đã lưu); audit `rules.evaluated` |
| `GET /api/v1/projects/{pid}/questions` | 5 vai trò đọc | Danh sách câu hỏi co-modeling + passed controls |
| `GET /api/v1/projects/{pid}/unmapped` | 5 vai trò đọc | Unmapped Queue |
| `POST /api/v1/projects/{pid}/unmapped/bulk-bind` | SAC | Bulk-bind nhóm unmapped vào asset + owner_type; audit `va.unmapped_bound` |
| `POST /api/v1/projects/{pid}/jira/sync` | SAC | Đẩy finding chưa có issue lên Jira (503 nếu chưa cấu hình, 502 nếu Jira lỗi); audit `jira.synced` |
| `POST /api/v1/jira/webhook` | Header `X-SAC-Webhook-Token` (so sánh constant-time với `SAC_JIRA_WEBHOOK_SECRET`) | Đồng bộ 2 chiều giới hạn: chỉ nhận trạng thái tới `READY_FOR_RETEST`, từ chối trạng thái đóng; chạy dưới `rls_session` với project scope; audit `jira.webhook_processed` / `jira.webhook_rejected` (DENIED) |
| `POST /api/v1/projects/{pid}/reports/excel` | 5 vai trò đọc | Xuất file Excel 6 sheet (không chứa SAC-only payloads); audit `report.exported` |
| `POST /api/v1/projects/{pid}/diagrams/lint` | SAC | Lint Draw.io XML theo assets/flows registry; audit `diagram.linted` |
| `POST /api/v1/projects/{pid}/diagrams` | SAC | **Chặn upload nếu lint lỗi** → 422 kèm danh sách `errors[{code, message, cell_id}]`; audit `diagram.lint_failed` (DENIED) |
| `PATCH /api/v1/projects/{pid}/findings/{fid}/sac-notes` | SAC | Cập nhật `sac_exploit_notes`/`va_raw_evidence` độc lập: nonce 96-bit mới mỗi lần, dùng chung `dek_wrapped`, cột kia không đổi; audit `finding.sac_notes_updated` |
| `GET/POST/DELETE /api/v1/projects/{pid}/members...` | đọc: 5 vai trò; ghi: SAC | Quản lý membership (xem mục 1) |

`POST /projects/{pid}/findings/{fid}/risk-acceptance` đã chuyển sang dùng `lifecycle.build_snapshot_bundle` + `canonical_bundle_bytes` (một nguồn duy nhất cho bundle snapshot).

## 5. Kiểm thử

Lệnh: `cd backend && ../.venv/bin/python -m pytest -q` (PostgreSQL 16 test container `sac-tm-pg-dev`, DB `sac_tm_test` được drop/tạo lại + `alembic upgrade head` mỗi phiên).

**Kết quả: 156 passed** (94 test 1A hồi quy + 62 test 1B mới), 0 failed.

| File test 1B | Số test | Nội dung chính |
| :--- | :---: | :--- |
| `test_fingerprint.py` | 4 | SHA-256 đủ 64 hex, không cắt ngắn, chuẩn hóa, đổi bất kỳ phần nào/thứ tự |
| `test_drawio_linter.py` | 13 | Sample diagram pass; đủ 13 mã lỗi; XML nén; cảnh báo unplotted |
| `test_k8s_analyzer.py` | 6 | Topology mẫu, cờ exposure, netpol matchExpressions + `ingress:[{}]`/`egress:[{}]` → `has_overly_permissive_netpol`, RBAC wildcard/secrets |
| `test_rule_engine.py` | 4 | R1–R8 + R6-SNIPPET dedup + TCVN/CIS; 3 trạng thái UNKNOWN/FALSE/TRUE; rule pack tùy biến |
| `test_va_correlator.py` | 4 | APP / INFRA_SIDECAR N–N / SHARED_BASE N–N / host; VEX suppressed không vào unmapped; nhóm unmapped + severity breakdown |
| `test_lifecycle.py` | 6 | `resolve_status_for_incoming`; decommission N–N (chỉ pending khi mọi asset inactive, reopen khi quay lại); snapshot bundle canonical |
| `test_findings_nonce.py` | 3 | Nonce 96-bit mới khi cập nhật riêng từng cột, cột kia giữ nguyên ciphertext + vẫn giải mã, `dek_wrapped` không đổi; lần ghi secret đầu tạo DEK; unit test `reencrypt_column` |
| `test_project_membership.py` | 5 | Creator dùng ngay project mới không cần token scope; thêm/xóa member; PLATFORM_ADMIN không thể là member & không đọc được; cross-tenant RLS; chỉ SAC ghi |
| `test_jira_adapter.py` | 8 | REST v2 payload + Basic auth, transitions/comment, lỗi → `IssueTrackerError`, health; sync dedup + không lộ exploit notes; webhook từ chối Done/Closed/Resolved/Won't Do, cap `READY_FOR_RETEST`, 401/503, finding finalized, comment-only |
| `test_excel_exporter.py` | 3 | Unit test 6 sheet + data validation; end-to-end sau ingest K8s+VA+diagram (10 TM-Design, 4 VA-CVE, 1 unmapped, 4 câu hỏi, 2 VEX suppressed, tất cả asset/flow "OK" trên diagram); không chứa SAC-only payloads |
| `test_ingestion_api.py` | 6 | Ingest K8s idempotent + cập nhật `exposure_flags`; ingest VA + unmapped + bulk-bind + scan sau tự map; rules evaluate/questions; lint gate 422 + lint endpoint; decommission N–N qua re-ingest; RBAC + audit events |

### Kiểm tra live stack

- `docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d --build backend` → container healthy; log `Running upgrade 0001_initial -> 0002_m1b_engines`.
- `GET http://127.0.0.1:18080/api/v1/ready` → 200 `{"status":"ok",...}`.
- `alembic_version = 0002_m1b_engines`; 2 bảng mới có tổng 8 policy RLS.
- `cd frontend && npm run build` → thành công (không thay đổi frontend trong 1B).

## 6. Ghi chú vận hành

- Cấu hình Jira (tùy chọn): `SAC_JIRA_BASE_URL`, `SAC_JIRA_EMAIL`, `SAC_JIRA_API_TOKEN`, `SAC_JIRA_PROJECT_KEY`, `SAC_JIRA_WEBHOOK_SECRET`. Khi chưa cấu hình, `POST /jira/sync` trả 503 và webhook trả 503; các chức năng khác không bị ảnh hưởng.
- VA ingest dùng `projects.last_k8s_analysis` của lần ingest K8s gần nhất; nếu chưa từng ingest K8s, correlator dựng topology xấp xỉ từ `assets.selectors` (sidecar có thể không có affected assets cho tới khi ingest K8s).
- Asset được coi là K8s-managed khi có selector thuộc `k8s_workload`, `k8s_service`, `k8s_labels`, `k8s_ingress`, `image_repos`, `fqdns` — chỉ các asset này mới tham gia decommission.
