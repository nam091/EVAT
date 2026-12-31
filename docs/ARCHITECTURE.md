# EVAT — Kiến trúc hệ thống

Tài liệu này mô tả kiến trúc kỹ thuật của **EVAT v2.3.3** — nền tảng VA-First dựa trên bằng chứng, xây dựng mới từ đặc tả SAC v2 và các ADDENDUM (giữ nền VA-First; Host Audit, parser mạng doanh nghiệp, bằng chứng đính kèm, bulk verification, What-If không lưu CSDL, Manual Override 3 thao tác, TCVN 11930 tham chiếu sơ bộ, kho tri thức nội bộ, export `.xlsx`/JSON/Draw.io, DFD 2 tầng + ELK Web Worker, Exploitable Pivot + Remediation Planner, schema `evat.arch.v1`; v2.3.0 bổ sung Trust Boundary frame + gộp/khóa nhãn cạnh + dedupe CỔNG BIÊN + PNG 2x/3x/SVG nền trắng, tinh gọn layout 1360 + motion, portable bundle `.evat.zip`, Excel Retest Diff 5 sheet và round-trip nhập Excel xác minh; vẫn bỏ Attack Tree, lưu What-If vào DB và Word `.docx`; v2.3.2 bổ sung Spotlight hover/ghim cạnh–node, dây trung tính + casing cầu vượt, tách làn ELK và làm sạch xuất PNG/SVG; v2.3.3 hoàn thiện UI theo phản hồi (Login card gọn căn giữa, Dự án card full-width, cắt chữ thừa trong drawer/override, căn form 36px, menu `⋯` DFD chỉ còn mục phụ, export trước `⋯` ở Xác minh, animation progress + số liệu) và thêm Cài đặt 3 tab Provider AI/Prompt AI/Giao diện với `GET/PUT /settings/ai`; siết Fix 1–5).

## 1. Mục tiêu & bất biến

1. **VA-First, bằng chứng trước**: mọi kết luận về giảm nhẹ rủi ro phải gắn bằng chứng thủ công (`evidence_note`); hệ thống không bao giờ tự kết luận "an toàn".
2. **Zero-AI Core**: toàn bộ phân tích (phơi nhiễm, STRIDE, đường tấn công, What-If, rủi ro tồn dư, clustering, TCVN) chạy bằng luật tất định, không phụ thuộc LLM.
3. **100% air-gapped**: không CDN, không external worker, không `eval`; mọi thư viện/font được bundle trong build.
4. **Multi-tenant + FORCE RLS** trên **10/10 bảng dữ liệu dự án** và `knowledge_overrides`; RBAC đúng 4 vai trò.
5. **Không hardcode dữ liệu mẫu** trong mã ứng dụng; dữ liệu mẫu chỉ nằm ở `samples/` và test fixtures.
6. **Tất định & kiểm chứng được**: kết quả phân tích ổn định qua các lần nạp lại; blind rename pass khóa bằng SHA-256.
7. **Đúng phạm vi ADDENDUM**: không Attack Tree, không bảng/API/UI lưu What-If, không Word `.docx`, Manual Override chỉ 3 thao tác (Crown Jewel, Trust Boundary/Zone, Merge node).

## 2. Sơ đồ thành phần

```mermaid
flowchart TB
  subgraph Browser
    SPA["React SPA<br/>Hash router · Zustand · SVG Canvas<br/>elkjs + Inter bundled<br/>features: what-if · evidence · graph-override · bulk-verify · tcvn · export"]
  end
  subgraph Server["FastAPI v2.3.3 (uvicorn)"]
    MW["Security headers / CSP<br/>CORS / Error handlers"]
    AUTH["auth + deps<br/>JWT · RBAC · RLS context"]
    subgraph Routes
      R1["projects · ingest"]
      R2["graph · subdiagram · node · provenance<br/>graph override (PATCH node, merge-nodes)"]
      R3["verifications · findings · bulk"]
      R4["stride · advisory"]
      R5["overview · kpi · snapshots · retest-diff · tcvn"]
      R6["evidences · exports · what-if · bundles"]
      R7["admin · users · audit-logs · knowledge"]
      R9["settings/ai (Provider AI · Prompt AI · Giao diện)"]
      R8["health"]
    end
    subgraph Services
      S1["ingest_service / graph_store"]
      S2["analysis_service"]
      S3["verification_service / bulk_verification_service"]
      S4["stride_service"]
      S5["snapshot_service / kpi_service / tcvn_service"]
      S6["evidence_service / graph_override_service / what_if_service"]
      S7["knowledge_service · export_service · bundle_service · excel_import_service<br/>exporters/{context,json,excel,retest_excel,drawio}"]
      S8["project_service / admin_service / audit_service / settings_service"]
    end
    subgraph Engines
      E1["entity_resolution (Fix 2)"]
      E2["sanitizer"]
      E3["stride mapper"]
      E4["clustering"]
      E5["acl (ordered first-match + LPM)"]
      E6["attack_simulator (Fix 1 flow_pair)"]
      E7["verification (residual matrix, Fix 4)"]
      E8["what_if (in-memory, 6 actions)"]
      E10["remediation_planner (greedy ≤5 bước)"]
      E11["dfd_overview (Level 0 Trust Boundary + complex blocks)"]
      E9["tcvn_mapper (disclaimer)"]
    end
    subgraph Ingestors
      I1["registry + builtins"]
      I2["nessus · k8s · ad · architecture"]
      I3["host_audit (Nessus Compliance / HardeningKitty / Lynis)"]
      I4["network facade → network/{common,structured,csv_rules,cisco,fortigate,paloalto,builder}"]
    end
  end
  subgraph Data["PostgreSQL 16"]
    PG[("JSONB tables<br/>10 bảng dự án FORCE RLS<br/>knowledge_overrides RLS<br/>append-only trigger")]
  end
  SPA -->|"HTTP /api/v1 + JWT"| MW --> AUTH --> Routes --> Services
  Services --> Engines
  Services --> Ingestors
  Services --> PG
```

- Backend vào từ `backend/app/main.py`: middleware security headers (CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, Cache-Control cho `/api`), CORS, exception handlers thống nhất `{"detail": {"code", "message", "details?"}}`, router prefix `/api/v1`.
- Khi `EVAT_SERVE_FRONTEND=true`, backend mount `/assets` và phục vụ SPA fallback cho mọi đường dẫn không phải `/api`.
- Trong Docker, Nginx phục vụ SPA và proxy `/api/` tới `backend:8000`; CSP và security headers được áp ở cả Nginx và backend.
- **Module hóa v2.3.3**:
  - Ingestor registry: `app/ingestors/registry.py` đăng ký `detect/ingest`, `builtins.py` gom các nguồn; `network.py` là facade mỏng trỏ vào package `app/ingestors/network/`; `host_audit.py` tách riêng.
  - Engine thuần: `attack_simulator.py` (Exploitable Pivot + `topology_status`), `remediation_planner.py` (greedy tối đa 5 bước, không `BLOCK_NODE`), `dfd_overview.py` (Level 0 có `boundaries` Trust Boundary + complex block, `frameless: false`), `clustering.py` (CỔNG BIÊN dedupe theo node/cụm đích), `what_if.py` (6 hành động, không chạm DB), `tcvn_mapper.py`; các service gọi engine và tự lo audit/persistence.
  - Service/route riêng: `evidences`, `graph_override`, `what_if` (gồm `remediation-plan`), `architecture` (sample + extraction prompt), `knowledge`, `bulk_verification`, `tcvn`, `bundle_service` (`GET /projects/{id}/bundle`, `POST /projects/import-bundle`), `excel_import_service` (`POST /projects/{id}/verifications/import-excel`), `snapshot_service` (`retest_diff` nhận `current_id`), `exporters/{context,json,excel,retest_excel,drawio}`; `settings` (`GET/PUT /settings/ai`) + `settings_service` lưu `ai_config` trong `app_settings` (API key không trả ra client), render prompt AI và tính `ai_endpoint_configured` cho `/health`.
  - Schema `evat.arch.v1`: `app/knowledge/evat-arch-v1.schema.json` (JSON Schema Draft 2020-12, không `$schema`/`$id` mạng ngoài), `evat-arch-v1.sample.yaml`, `evat-arch-v1.extraction-prompt.txt`; `ingestors/architecture.py` validate schema + semantic, trả `422 ARCHITECTURE_SCHEMA_INVALID` kèm `details`, sinh warning `EXTRACTED_DATA_NEEDS_CONFIRMATION` cho dữ liệu trích xuất và vẫn nhận YAML legacy `nodes`/`edges`.
  - Frontend feature modules: `src/features/{what-if,evidence,graph-override,bulk-verify,tcvn,export}`; `components/ui/motion.tsx` (`AnimatedNumber`, `SegmentedControl`), `components/layout/Sidebar.tsx`; các page chỉ compose.

## 3. Mô hình dữ liệu & RLS

Migration: `backend/alembic/versions/0001_initial_evat_core.py` → `0002_evat_v21_big_update.py` (Alembic, chạy bằng `EVAT_MIGRATION_DATABASE_URL` với role owner). Migration 0002 idempotent và đã được test sạch từ 0001 trên DB mới.

| Nhóm | Bảng | Vai trò |
| --- | --- | --- |
| Nền tảng | `tenants`, `users`, `app_settings` | Tenant, tài khoản RBAC, feature flags toàn cục + cấu hình AI (`ai_config`) |
| Tenant (FORCE RLS) | `knowledge_overrides` | Override kho tri thức nội bộ theo tenant (`kind=cve_cwe`, payload JSONB CVE→CWE, entry_count, filename, updated_at) |
| Dự án (**10 bảng FORCE RLS**) | `projects` | Đợt đánh giá: mã, trạng thái `DRAFT/ACTIVE/TEST/FINALIZED`, crown jewel roles |
| | `ingest_batches` | Lịch sử nạp: nguồn, chế độ, thống kê, cảnh báo |
| | `graph_nodes`, `graph_edges` | Đồ thị hợp nhất: node/edge canonical key, attributes JSONB, provenance/status; node có `layers`, `manual_overrides`, `merged_from_keys` |
| | `findings` | Phát hiện chuẩn hóa: `finding_ref_id`, severity, STRIDE labels, structured flags, evidence JSONB, `is_active` |
| | `finding_verifications` | Bằng chứng xác minh: status, control, original/residual severity, exposure, lateral warning, verified_by |
| | `stride_assessments` | Ghi chú thủ công STRIDE theo `(target_type, target_key, category)` |
| | `assessment_snapshots` | Baseline/retest snapshot với payload JSONB (findings, paths, summary) |
| | `audit_logs` | Nhật ký kiểm toán theo tenant/dự án |
| | `evidence_attachments` | Tệp bằng chứng đính kèm: `finding_ref_id` hoặc `stride_assessment_id`, filename, stored_name, content_type, size_bytes, sha256, uploaded_by |

**Không có** bảng `what_if_scenarios`, không có bảng/API lịch sử What-If, không có Attack Tree.

### RLS

- 10 bảng dự án bật `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` và `FORCE ROW LEVEL SECURITY`; `knowledge_overrides` bật `ENABLE + FORCE` theo tenant.
- Policy lọc theo `current_setting('app.tenant_id', true)`; với bảng có `project_id`, lọc thêm theo quyền dự án; `projects` lọc theo tenant + `created_by`/thành viên.
- Mỗi request xác thực gọi `apply_rls_context(session, tenant_id, user_id)` để đặt GUC cục bộ transaction (`set_config(..., true)`).
- Role runtime `evat_app` được tạo với `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT`; migration/seed dùng `evat_owner`. Nhờ vậy ngay cả khi tầng ứng dụng quên `WHERE tenant_id`, PostgreSQL vẫn cưỡng chế cô lập.
- Healthcheck `/api/v1/health` truy vấn `pg_class.relrowsecurity`/`relforcerowsecurity` và báo `10/10 bảng dữ liệu dự án`, `rls_forced_all=true`.

### Append-only & xóa sạch dự án

- Trigger `evat_append_only_guard` chặn `UPDATE/DELETE` trên dữ liệu dự án khi `projects.status = 'FINALIZED'` (áp dụng trên đủ 10 bảng dự án, kể cả `evidence_attachments`).
- Dự án `DRAFT/TEST` được phép xóa; `project_service.delete_project` xóa theo thứ tự phụ thuộc, xóa tệp bằng chứng vật lý và trả `remaining_rows` = 0 cho cả 10 bảng. Xóa `FINALIZED` trả `409 PROJECT_FINALIZED`.
- Chuyển trạng thái hợp lệ: `DRAFT → ACTIVE → TEST → DRAFT`, `* → FINALIZED` (chỉ từ `ACTIVE`/`TEST`, có xác nhận ở UI); `FINALIZED` không thể sửa/xóa.

## 4. Luồng nạp dữ liệu (Menu 1)

`POST /api/v1/projects/{id}/ingest/{nessus|k8s|network|ad|host-audit|architecture}` (multipart `file`, riêng K8s có `source_mode`).

1. **Đọc & kiểm tra an toàn** (`ingest_service.read_upload_bytes`): giới hạn kích thước upload (50 MB), kiểm tra zip (tỉ lệ nén, số entry, path traversal, tổng dung lượng giải nén), từ chối file rỗng; mọi lỗi trả `422` với mã lỗi rõ ràng (không HTTP 500).
2. **Registry & parser theo nguồn**:
   - `nessus.py`: `lxml`/`defusedxml` đọc `.nessus`, chuẩn hóa host (IP/FQDN/hostname), finding theo plugin/CVE/CVSS/CWE, bỏ qua mức INFO (đếm `info_skipped`), gán STRIDE 3 tầng; dùng thêm `knowledge/nessus_family_stride.json`.
   - `k8s.py`: nhận live snapshot (`kubectl get ... -o json/yaml`) hoặc static manifest; tự nhận diện `LIVE_SNAPSHOT`/`STATIC_MANIFEST`; chặn Helm thô (`{{ ... }}`, `Chart.yaml`); dựng node Ingress/Service/Deployment/Pod/Namespace/ServiceAccount/RBAC; tạo finding posture; sanitizer che secret.
   - `network.py` (facade) → `network/` package: `structured.py` (YAML/JSON), `cisco.py` (ASA/IOS ACL, object-group, service object), `fortigate.py` (`.conf`), `paloalto.py` (`.xml`/set-style), `csv_rules.py`, `common.py` (bundle/zone/device helpers), `builder.py` (dựng node/edge/finding). Tính luồng thực tế bằng ACL first-match + LPM; phát hiện rule shadowed; **Fix 3**: chỉ nối zone–host theo CIDR khớp hoặc một representative, không tạo cạnh Cartesian giữa mọi zone và mọi host.
   - `ad.py`: BloodHound JSON (users, groups, computers, domains, OUs, GPOs, ACLs); finding AD hygiene (Kerberoast, AS-REP, DCSync, privileged group, local admin, cleartext secret, disabled privileged); gắn structured flags.
   - `host_audit.py`: nhận Nessus Compliance (`.nessus`), HardeningKitty JSON, Lynis CSV; tạo node HOST và finding `HOST_AUDIT` cho kiểm tra thất bại; tự nhận diện qua registry.
   - `architecture.py`: `architecture.yaml` bổ sung node/edge còn thiếu.
3. **Entity Resolution** (`engines/entity_resolution.py`): gom thực thể theo đa khóa `(IP/CIDR, FQDN, hostname, canonical_host, SID, namespace/service)`; **Fix 2**: `canonical_host` chỉ gộp khi `(cùng domain hoặc một bên không có domain) AND (một bên không có IP hoặc giao IP khác rỗng)`; trả canonical key ổn định.
4. **Ghi đồ thị hợp nhất** (`services/graph_store.py`): upsert node/edge/finding theo canonical key; `finding_ref_id` sinh ổn định từ `(source_domain, asset_key, vuln_id, port/protocol)`; lưu `first_seen/last_seen`, `is_active`, `layers`; nạp lại cùng nguồn cập nhật thay vì nhân bản, vô hiệu hóa finding biến mất trong phạm vi nguồn (phục vụ retest); tôn trọng `manual_overrides` (Crown Jewel, Trust Boundary/Zone) và map node đã gộp qua `merged_from_keys`.
5. **Sanitizer** (`engines/sanitizer.py`): che `[REDACTED]` trước khi ghi DB cho `Secret.data/stringData`, password, token, API key, bearer, connection string; đếm `redactions` trong batch stats.
6. **Batch & audit**: ghi `ingest_batches` (source_kind, source_mode, filename, stats, warnings) + `audit_logs` action `ingest.completed`.

### Bằng chứng đính kèm

- `POST /projects/{id}/evidences` nhận `file` + `finding_ref_id` hoặc `stride_assessment_id` (bắt buộc một trong hai).
- Chỉ nhận `.png/.jpg/.jpeg/.webp/.txt/.log/.json/.csv/.pdf`, tối đa **10 MB**; kiểm tra phần mở rộng, MIME khớp, magic bytes ảnh/PDF, UTF-8 và JSON hợp lệ cho tệp text; tên tệp chống path traversal/ký tự điều khiển.
- Tệp lưu local dưới `EVAT_EVIDENCE_DIR` với tên ngẫu nhiên; DB lưu `stored_name`, `sha256`, `size_bytes`; nội dung phục vụ qua `GET .../evidences/{id}/content` có kiểm tra quyền dự án (không public URL), kèm header `X-Evidence-SHA256`.
- Upload/xóa ghi audit `evidence.uploaded` / `evidence.deleted`; xóa dự án xóa sạch tệp vật lý.

## 5. Phân tích & mô phỏng (Menu 2)

### 5.1. Security-Equivalence Clustering + Outlier Breakout

`engines/clustering.py`:

- Gom node theo khóa tương đương `(trust_boundary, machine_segregation, role_tech, risk_profile_hash)` theo Shostack, tạo nhãn gọn `Web Server ×4`, `Core API ×4`, `AD User ×120`…
- **Outlier Breakout**: node có `is_outlier=true` hoặc nằm trên đường tấn công (`on_attack_path`) không bị gộp chìm; outlier giữ node riêng kèm lý do (`critical_cve`, `exposed_admin_port`, `privileged`, `host_network`, `host_path`, `attack_path`…).
- Cluster expose `layers` (ví dụ DC01 gộp `AD + NETWORK`), `manual_overrides`, `merged_from_keys`, `member_keys`, `member_count`, `severity` = mức cao nhất trong nhóm; `is_crown_jewel` nếu chứa role Crown Jewel (mặc định `Database`, cấu hình theo dự án, hoặc override thủ công).
- Subdiagram: `build_subdiagram_payload` mở chi tiết các thành phần bên trong khối gom, giữ nguyên ngữ cảnh severity/outlier.

**CỔNG BIÊN dedupe (v2.3.0)**: `clustering.py::boundary_stub_map` gom các luồng cắt biên theo **node/cụm đích duy nhất** (`outside_key`) thay vì từng cạnh; nếu có cả hai chiều thì `direction="both"` kèm `directions[]`, gộp nhãn cạnh thành `edge_labels[]` và `count` để UI hiển thị một pill `×N`.

### 5.2. ACL & LPM

`engines/acl.py`:

- Đánh giá rule theo đúng thứ tự first-match từ trên xuống; hỗ trợ `any-any`, `deny` phía trên `any-any` (không báo giả), địa chỉ/CIDR/service/port.
- **Longest Prefix Match** cho bảng định tuyến/địa chỉ; phát hiện **shadowed rules** (rule không bao giờ khớp do rule trước đã bao phủ).
- Kết quả là các luồng `OBSERVED` thực tế giữa zone/thiết bị; luồng suy luận từ K8s (ví dụ HTTP ingress) đánh dấu `INFERRED` để người dùng xác nhận/bỏ.

### 5.3. Attack Simulator xuyên miền & Fix 1

`engines/attack_simulator.py`:

- Đồ thị có trọng số trên node/edge; tìm đường chi phí thấp nhất từ entry point (External/WAN) tới Crown Jewel bằng Dijkstra/BFS có trọng số, dừng tại Crown Jewel.
- Trọng số phụ thuộc mức tồn dư hiệu lực của finding trên tài sản (`CRITICAL=1, HIGH=2, MEDIUM=4`, dưới MEDIUM không đủ điều kiện khai thác), cộng chi phí di chuyển theo loại luồng; finding bị loại (`FALSE_POSITIVE`, `NOT_APPLICABLE`) hoặc tồn dư dưới MEDIUM không mở đường tấn công.
- **Fix 1**: khi đi qua firewall, đường tấn công phải nối đúng `flow_pair` của luồng vào/ra; các cạnh song song cùng `(u, v, flow_pair)` được gộp nhưng vẫn giữ `edge_keys`/lý do, tránh lối tắt chéo zone không có ACL tương ứng.
- **Choke Points**: với mỗi node/khối, tính % đường tấn công bị triệt tiêu nếu loại bỏ nó (Exposure Reduction), sắp xếp giảm dần.
- **Feedback Loop**: sau mỗi lần lưu/sửa/xóa xác minh (kể cả bulk), `verification_service`/`bulk_verification_service` chạy lại mô phỏng trước/sau (`feedback_after_change`), trả `feedback` cho UI (cảnh báo bypass di chuyển ngang nếu đường vòng còn tồn tại, số đường bị loại) và ghi audit.

### 5.4. What-If không lưu CSDL

`engines/what_if.py` (thuần, không DB) + `services/what_if_service.py` + `POST /projects/{id}/simulate/what-if`:

- Nhận `actions` gồm đúng 5 loại: `BLOCK_NODE`, `BLOCK_EDGE`, `PATCH_FINDING`, `PATCH_CVE`, `APPLY_CONTROL` (kiểm soát phân vùng `SEGMENTATION` / `K8S_NETWORK_POLICY`).
- Engine clone dữ liệu trong bộ nhớ, áp dụng lần lượt, tính lại clustering + đường tấn công + rủi ro; trả `paths_before`, `paths_after`, `paths_eliminated`, `eliminated_paths`, `remaining_paths`, `new_paths`, `exposure_reduction_pct`, `crown_jewels_protected`, `crown_jewels_still_exposed`, `risk_score_before/after`, `bypass_detected`, `bypass_warning`, `new_top_choke_points`, `message`.
- **Không ghi DB, không audit, không lưu lịch sử**; UI vẽ overlay nét đứt xanh cho phần tử bị loại bỏ và xuất JSON phía client. `POST` yêu cầu quyền đọc dự án (mô phỏng không thay đổi dữ liệu).

### 5.5. Manual Override 3 thao tác

`services/graph_override_service.py` + route `PATCH /graph/nodes/{node_key}` và `POST /graph/merge-nodes`:

1. **Crown Jewel**: bật/tắt `is_crown_jewel`, lưu lý do `crown_jewel_reason`; ghi `manual_overrides` để re-ingest không ghi đè.
2. **Trust Boundary / Zone**: đổi `trust_boundary` / `zone` (1–120 ký tự), tính lại `is_boundary_crossing` trên các cạnh liên quan; ghi `manual_overrides`.
3. **Merge node**: gộp `source_key` vào `target_key`; chuyển finding/edge, gộp cạnh trùng, bỏ self-loop, hợp nhất `layers`, `manual_overrides`, `merged_from_keys`; re-ingest map node nguồn về node đích.
- Mọi thao tác ghi audit `graph.node_overridden` / `graph.nodes_merged`; dự án `FINALIZED` trả `409 PROJECT_FINALIZED`.

### 5.6. STRIDE 2 lớp

`engines/stride.py` + `app/knowledge/*.json` + `services/stride_service.py`:

- **Lớp 1 — Auto-baseline tất định**:
  - Mapper 3 tầng cho Nessus: (1) thẻ `<cwe>` hoặc bảng offline `cve_cwe.json` (có thể override bởi kho tri thức tenant) → `cwe_stride.json`; (2) fallback CVSS3 (C/I/A) + pluginFamily + từ khóa chuẩn (`RCE`/`Privilege Escalation` → E, `Auth Bypass`/`Default Creds` → S, `DoS` → D); (3) không khớp → `UNMAPPED` (không đoán bừa).
  - K8s/Network/AD/Host Audit dùng bảng luật offline; riêng Host Audit dùng `nessus_family_stride.json`/rule host audit.
  - **STRIDE-per-element** trên cụm thành phần (chống nhân bản cảnh báo) và **STRIDE-per-interaction** riêng cho luồng cắt Trust Boundary hoặc phá Machine Segregation; mỗi dòng mang badge `layers` (`Mạng`, `App/K8s`, `AD`).
- **Lớp 2 — Guided prompts & ghi chú thủ công**: mỗi ô có 2–3 câu hỏi gợi ý theo loại thành phần (`guided_prompts.json`); kỹ sư lưu ghi chú + kết luận (`NEEDS_REVIEW`, `MITIGATED`, `ACCEPTED_RISK`, `NOT_APPLICABLE`); ô có ghi chú chuyển trạng thái `MANUAL`; có thể đính kèm bằng chứng ảnh/log theo `stride_assessment_id`.
- **AI Advisory (tùy chọn, mặc định tắt)**: chỉ gọi `EVAT_AI_ENDPOINT` nội bộ/ZDR khi cờ `enable_ai_advisory` bật; nếu chưa cấu hình trả `422 AI_NOT_CONFIGURED`; mọi output gắn `UNVERIFIED` và chỉ là gợi ý câu hỏi/nháp, không tác động mức phơi nhiễm.
- Thống kê: tổng ô, ô tự động, ô thủ công, ô trống, độ phủ, số finding đã ánh xạ, finding `UNMAPPED`.

### 5.7. TCVN 11930:2017 (tham chiếu sơ bộ)

`engines/tcvn_mapper.py` + `services/tcvn_service.py` + `GET /projects/{id}/tcvn`:

- Hằng số bắt buộc `TCVN_DISCLAIMER = "Ánh xạ tham chiếu kỹ thuật (sơ bộ)"`; mọi API/UI/Excel/JSON đều kèm disclaimer này.
- 4 nhóm yêu cầu (`An toàn mạng`, `An toàn máy chủ & ứng dụng`, `Quản lý định danh & truy cập`, `Giám sát & lưu vết log`) và 5 cấp độ (Cấp 1–5).
- Trạng thái nhóm: `COMPLIANT` → `Chưa có phát hiện`, `PARTIAL` → `Cần rà soát`, `AT_RISK` → `Cần ưu tiên`. Không tính/không hiển thị `% tuân thủ TCVN 11930`.
- Phân bổ cấp độ dựa trên residual severity, nâng Cấp 5 cho tài sản Crown Jewel còn finding HIGH/CRITICAL; thống kê số phát hiện chưa khắc phục theo cấp.

## 6. Xác minh bằng chứng & ma trận tồn dư (Menu 4)

`engines/verification.py`, `services/verification_service.py`, `services/bulk_verification_service.py`, `models.FindingVerification` (CHECK constraints + FORCE RLS).

### 6.1. Ma trận hạ bậc

| Trạng thái | Kiểm soát bù | `lateral_movement_warning` | Hạ bậc tối đa | `effective_exposure` |
| --- | --- | --- | --- | --- |
| `UNVERIFIED`, `CONFIRMED` | — | — | 0 | `PUBLIC` |
| `FALSE_POSITIVE`, `NOT_APPLICABLE` | — | — | → `NONE` (loại khỏi đường tấn công) | `NOT_APPLICABLE` |
| `MITIGATED_BY_CONTROL` | `SEGMENTATION`, `K8S_NETWORK_POLICY` | `false` | 2 bậc | `ISOLATED` |
| `MITIGATED_BY_CONTROL` | `SEGMENTATION`, `K8S_NETWORK_POLICY` | `true` | 1 bậc | `FILTERED_INTERNAL` |
| `MITIGATED_BY_CONTROL` | `PERIMETER_FIREWALL`, `WAF`, `MTLS_AUTH`, `INTERNAL_ONLY`, `OTHER` | `false` | 1 bậc | `FILTERED_INTERNAL` |
| `MITIGATED_BY_CONTROL` | `PERIMETER_FIREWALL`, `WAF`, `MTLS_AUTH`, `INTERNAL_ONLY`, `OTHER` | `true` | 0 bậc | `FILTERED_INTERNAL` |

Quy tắc bổ sung:

- `evidence_note` bắt buộc ≥ 3 ký tự (sau khi trim); thiếu → `422 VERIFICATION_INVALID`.
- `MITIGATED_BY_CONTROL` bắt buộc `compensating_control_type` thuộc danh sách; trạng thái khác bỏ qua control.
- `original_severity` luôn đọc từ bảng `findings` trong DB, không tin client; response trả cả `severity` gốc và `residual_severity`.
- **Fix 4**: `lateral_movement_warning` được tính lại từ structured flags của finding + attributes của node (`critical_cve`, `privileged`, `host_network`, `any_any`, `dcsync`, `cleartext_secret`) ở mỗi lần POST/PATCH/PUT, không giữ cờ cũ đã lỗi thời.
- `POST /verifications/preview` cho phép xem trước tồn dư/phơi nhiễm mà không ghi DB (dùng ở drawer).
- **Bulk verification**: `POST /verifications/bulk` chọn theo `finding_ref_ids` hoặc bộ lọc (`vuln_id`, `cve`, `source_domain`, `asset_keys`); áp dụng all-or-nothing cùng status/control/note/evidence_ref; trả `total`, `created_count`, `updated_count`, `findings`, `feedback`; ghi audit `verification.bulk_recorded`. UI dùng floating bar + modal kết quả, chọn nhanh tất cả cùng CVE.
- Xóa xác minh đưa finding về `UNVERIFIED`, chạy lại mô phỏng, ghi audit `verification.deleted`.
- Mọi thay đổi ghi audit: `verification.recorded`, `verification.deleted`, `verification.bulk_recorded`, `flow.provenance_updated`.
- Bằng chứng ảnh/log đính kèm finding qua `evidence_attachments` (xem §4), hiển thị thumbnail/lightbox trong `VerificationDrawer`.

### 6.2. Round-trip nhập Excel xác minh (v2.3.0)

- `excel_exporter.py` thêm cột 19 `finding_ref_id` (S) ẩn width 24 ở cuối sheet `Bảng 3 lớp` (không đổi 18 cột hiển thị, CF G/M và DataValidation J/L).
- `excel_import_service.py::import_verifications_excel` đọc lại sheet `Bảng 3 lớp`, yêu cầu 4 cột `finding_ref_id`, `Trạng thái xác minh`, `Bằng chứng xác minh`, `Kiểm soát bù`; map nhãn/code trạng thái và kiểm soát bù; bỏ qua dòng `UNVERIFIED` trống không có verification cũ và dòng không đổi.
- Validate **toàn bộ** trước khi ghi: có lỗi trả `422 EXCEL_IMPORT_INVALID` với `details{error_count, errors[]}` và không sửa bản ghi nào; thiếu cột bắt buộc cũng `422`; tệp > 15 MB `413 EXCEL_TOO_LARGE`; `FINALIZED` `409`.
- Cập nhật trong 1 transaction, tính lại `residual_severity`/`effective_exposure`, chạy feedback simulation 1 lần và ghi 1 audit `verification.excel_imported`.

## 7. Snapshot, Retest & Export (Menu 5)

- **Snapshot** (`services/snapshot_service.py`): lưu payload JSONB gồm findings (severity gốc, residual, verification status), danh sách đường tấn công hiện tại (hash, cost, narrative, crown jewel, crosses_domains) và summary; `kind = BASELINE | RETEST`.
- **Retest Diff**: so sánh snapshot baseline với trạng thái hiện tại theo khóa `(source_domain, finding_ref_id)` và `path.hash`:
  - `findings.fixed`: có trong baseline, không còn trong hiện tại;
  - `findings.new`: có trong hiện tại, không có trong baseline;
  - `findings.still_open`: còn cả hai (kèm `severity_changed` nếu residual thay đổi);
  - `paths.blocked / still_open / new`.
- **KPI 3 lớp**: `summary` (rủi ro gốc → trạng thái xác minh → rủi ro tồn dư, độ phủ, cảnh báo lateral, theo miền), `attack` (tổng đường, Crown Jewels, entry points, top paths, top choke points, `topology_status`/`topology_insufficient_reasons`), `graph` (clusters, raw nodes/edges, layers, outliers, crown jewels), `snapshots`.
- **Export** (`services/export_service.py` + `services/exporters/`):
  - JSON chuẩn hóa 3 lớp (`json_exporter.py`): project, summary, findings, attack_paths, stride_matrix, tcvn_11930_summary, `tcvn_disclaimer`, mappings.
  - Excel `.xlsx` (`excel_exporter.py`, openpyxl) đúng **5 sheet**: `Tổng quan`, `Bảng 3 lớp`, `Đường tấn công & Choke Point`, `STRIDE`, `TCVN 11930 (Sơ bộ)`; sheet Tổng quan + TCVN có disclaimer; `Bảng 3 lớp` có 2 DataValidation (trạng thái xác minh, kiểm soát bù), conditional formatting **chỉ** trên `G2:G{max_row}` (Mức gốc) và `M2:M{max_row}` (Mức tồn dư), không tô cột H (CVSS), CRITICAL `#8B0000`; `HOST_AUDIT` → `Kiểm tra cấu hình host`; cấp TCVN `Cấp 1..Cấp 5`; không xuất UUID thô, không chuỗi `% tuân thủ TCVN 11930`.
  - Draw.io XML offline (`drawio_exporter.py`).
  - Ở client: SVG/PNG sắc nét từ canvas hiện tại (chế độ `Thu gọn báo cáo`), tải trực tiếp không qua dịch vụ ngoài.
  - **Không có** xuất Word `.docx`/`python-docx` theo ADDENDUM. UI gom các định dạng vào dropdown `Xuất dữ liệu` (Excel, JSON, Draw.io) ở Overview/Verifications; What-If xuất JSON riêng phía client.

## 7.1. Exploitable Pivot, Topology Status & Remediation Planner (v2.2.0)

- **Exploitable Pivot**: node chỉ được dùng làm bàn đạp khi không phải `TRANSIT_KINDS` (External/Firewall/Router/Switch/Zone/Network/Ingress/Service/Namespace/Node/Domain/OU/Group), không phải Crown Jewel, và có ít nhất một finding active chưa loại trừ với residual `HIGH`/`CRITICAL` hoặc cờ cấu trúc trong `PIVOT_EXPLOIT_FLAGS` (`rce`, `auth_bypass`, `priv_esc`, `critical_cve`, `dcsync`, `cleartext_secret`, `privileged`, `host_network`, `exposed_admin_port`). Finding `MEDIUM` (ví dụ TLS 1.0) **không** đủ để pivot; node có cờ cấu trúc không có finding được gắn synthetic `PIVOT_FLAG`. Mỗi node/step có `exploitable_count`; narrative raw/display gắn `[CVE-… +N]` khi node có nhiều lỗ hổng khai thác.
- **Topology status**: `simulate_attack_paths` trả `topology_status` (`OK`/`INSUFFICIENT_TOPOLOGY`) và lý do (`NO_EXTERNAL_ENTRY`, `NO_CROWN_JEWEL`, `NO_FLOW_EDGES`); KPI/What-If/Planner đều mang trạng thái này; UI hiển thị đúng câu `"Chưa đủ dữ liệu topology để mô phỏng đường tấn công"` thay vì 0 đường.
- **Remediation Planner** (`engines/remediation_planner.py`): greedy tất định tối đa 5 bước, chọn candidate có `marginal_paths_eliminated / effort_weight` cao nhất (`LOW=1`, `MEDIUM=2`, `HIGH=3`; nhãn `Thấp`/`Trung bình`/`Cao`), hòa điểm theo action order/key. Candidate chỉ gồm `BLOCK_EDGE` (AD `ADMIN_TO`/`DCSYNC`/`GENERIC_ALL` hoặc rule WAN mở cổng quản trị), `PATCH_NODE_EXPLOITS` (gom toàn bộ finding active trên node/cluster, xóa cờ pivot khỏi node attributes), `PATCH_CVE`, `APPLY_CONTROL` (`K8S_NETWORK_POLICY`/`SEGMENTATION` giữa 2 Trust Boundary). Không bao giờ sinh `BLOCK_NODE` và bỏ qua node transit/crown. API `POST /projects/{id}/simulate/remediation-plan` stateless; UI hiển thị bước + `% giảm cộng dồn` + nút `Áp vào mô phỏng`.
- **Schema `evat.arch.v1`**: xem `docs/API.md` mục 2; `jsonschema==4.23.0` validate Draft 2020-12 + semantic trong `ingestors/architecture.py`; `source_mode` batch lưu `origin`; flow `MANUAL_VERIFIED` được giữ provenance; cảnh báo `EXTRACTED_DATA_NEEDS_CONFIRMATION` với message `"Dữ liệu trích xuất từ sơ đồ — cần xác nhận thực tế"`.

## 8. Frontend

### 8.1. Cấu trúc

- Hash router nhẹ (`src/lib/router.ts`): `#/login`, `#/projects`, `#/projects/{id}/{ingest|diagram|stride|verifications|overview}`, `#/admin`, `#/settings`; bảo vệ route theo token + role; `ProjectGate` xử lý trạng thái dự án và quyền.
- Zustand stores: `auth` (token + user + flags), `project` (dự án hiện tại), `theme` (light/dark lưu localStorage, tôn trọng `prefers-color-scheme`), `toast` (góc dưới phải, tự ẩn).
- `AppShell`: khóa layout `h-screen`, main container `page-enter mx-auto w-full max-w-[1360px] px-6 py-5`; `Sidebar.tsx` tách riêng, `sticky top-0 h-screen`, nền tách lớp `bg-slate-50/90 border-slate-200/80` (Light) / `dark:bg-slate-950 dark:border-slate-800/80` (Dark), logo + badge `v2.3.3`; thẻ chọn dự án gọn (`bg-white dark:bg-slate-900 border rounded-lg shadow-2xs`, chấm trạng thái DRAFT/FINALIZED, chevron, popover); 3 nhóm menu với micro-label `10px uppercase tracking-wider` (`Dữ liệu & Mô hình`, `Đánh giá & Báo cáo`, `Hệ thống` — v2.3.3 thêm Cài đặt, admin có thêm nút Cài đặt ở footer) kèm badge số đường tấn công / phát hiện chưa xác minh lấy từ KPI; active indicator đo bằng ref (`offsetTop`/`offsetHeight`) + `ResizeObserver`, accent bar `2.5px bg-blue-600`, transition `160ms`; thu gọn icon rail `240px ↔ 64px` lưu `localStorage` (`evat_sidebar_collapsed`), tooltip hover + badge chấm; footer username + 1 nhãn vai trò (`ROLE_LABELS`), theme/logout là 2 icon button có tooltip; `prefers-reduced-motion` tắt transition.
- **Feature modules v2.3.3 (bổ sung v2.3.2)**:
  - `components/ui/motion.tsx`: `AnimatedNumber` (280ms easeOutCubic, hỗ trợ `delay`, `data-animated-number`, tôn trọng `prefers-reduced-motion`), `SegmentedControl` (pill trượt 180ms) cho mode DFD và tab STRIDE/Admin.
  - `styles/theme.css`: transition 180ms cho modal/drawer/dropdown/toast/page, `.pop-in`, `.collapse-in`, `.theme-icon-rotate`, `.sidebar-nav-indicator`, hover card 180ms; dash động chậm chỉ `sim-flow-pulse` 2.4s (Attack Path) và `.whatif-eliminated-dash` 2.8s; `.evat-input` `min-height: 36px`, `.evat-bar-grow` 420ms cho progress bar; `Button` dùng px cố định (`sm` 32px, `md` 36px, icon 32px) vì root font-size 13.5px; reduced-motion tắt animation/transition.
  - **v2.3.3 UI & Settings**: `pages/LoginPage.tsx` card phẳng căn giữa trên nền blueprint (lưới 48px + topology SVG tĩnh có Trust Boundary nét đứt), topbar logo EVAT + theme toggle, chuỗi reveal lần lượt (blueprint line-draw 0–760ms + node pop 560ms+, logo drop 620ms, card rise 540ms, accent draw, tiêu đề 110ms → phụ đề 180ms → ô tên đăng nhập 280ms → ô mật khẩu 350ms → nút 420ms → demo 500ms → footer 580ms), 4 chip demo; motion toàn cục: `page-enter` theo `key={route.path}`, `.motion-stagger` (translate/opacity, không đè hover transform), `.motion-table` fade row, sidebar indicator/icon spring, `.evat-btn`/`.evat-card` lift, mobile drawer slide-in/out + Escape, dropdown/modal/drawer/toast spring, `AnimatedNumber` easeOutExpo 680ms, `.evat-bar-grow` 760ms + sheen; reduced-motion tắt toàn bộ animation/transition; `ProjectsPage` card full-width; `IngestPage` header/select gọn; `GraphOverridePanel`/`VerificationDrawer`/`EvidencePanel` cắt copy thừa và căn input/select/button 36px; `DiagramPage` menu `⋯` chỉ còn Làm mới/Cảnh báo sơ đồ/Xem JSON/Đặt lại bố cục (export trong `ExportMenu`); `VerificationsPage` thứ tự `Tải lại → Xuất dữ liệu → ⋯`; `KpiLayers`/`OverviewPage`/`TcvnCard` dùng `.evat-bar-grow` + `AnimatedNumber` có delay; `pages/SettingsPage.tsx` 3 tab Provider AI/Prompt AI/Giao diện gọi `api.settings.getAi/updateAi`, read-only với vai trò không được sửa; `App.tsx` mở `/settings` cho mọi user đã đăng nhập; `AppShell` drawer mobile nền đặc `bg-slate-50 dark:bg-slate-950` rộng `min(280px,86vw)`, viewport `user-scalable=yes, maximum-scale=5.0` + `html { touch-action: pan-x pan-y pinch-zoom }` cho phép zoom 2 ngón.
  - `ExportMenu` giữ animation `data-state` mở/đóng; `OverviewPage` chọn baseline + mốc đối chiếu snapshot/live, `AnimatedNumber` cho diff; `VerificationsPage`/`ProjectsPage` thêm menu `⋯` nhập Excel xác minh / nhập-xuất bundle `.evat.zip`.
- **Feature modules v2.2.0**:
  - `features/evidence/EvidencePanel.tsx`: upload kéo-thả/chọn tệp, validate 10 MB, thumbnail qua blob có auth, lightbox, tải xuống, xóa có xác nhận; dùng chung cho finding (`findingRefId`) và STRIDE (`strideAssessmentId`).
  - `features/what-if/WhatIfDrawer.tsx`: 6 loại hành động (gồm `PATCH_NODE_EXPLOITS`), nút `Đề xuất lộ trình tối ưu` + bước/nhãn nỗ lực `% giảm cộng dồn` + `Áp vào mô phỏng`, kết quả trước/sau, danh sách đường bị triệt tiêu, cảnh báo bypass, xuất JSON client.
  - `features/graph-override/GraphOverridePanel.tsx`: đúng 3 thao tác Crown Jewel, Trust Boundary/Zone, Merge node; hiển thị read-only cho `DEV_INFRA`/`FINALIZED`.
  - `features/bulk-verify/BulkVerifyBar.tsx`: floating bar + modal all-or-nothing, chọn tất cả cùng CVE, hiển thị kết quả trước khi đóng và xóa chọn.
  - `features/tcvn/TcvnCard.tsx`: 4 nhóm + 5 cấp độ + disclaimer bắt buộc.
  - `features/export/ExportMenu.tsx`: dropdown `Xuất dữ liệu` gọn trong header.
- `VerificationDrawer` dùng chung cho Menu 2 (node/flow) và Menu 4 (bảng finding): hiển thị mức gốc, preview tồn dư, cảnh báo lateral, bằng chứng thủ công, lịch sử xác minh, form trạng thái + kiểm soát + ghi chú, và `EvidencePanel`.
- `KpiLayers` hiển thị 3 lớp KPI, top paths, choke points, snapshot/retest diff; `OverviewPage` compose thêm `TcvnCard` + `ExportMenu`.
- UI primitives tự viết (`Button`, `Card`, `Badge`, `Modal`, `Drawer`, `Select`, `MoreMenu`, `Tabs`, `ToastHost`, `States`) — không phụ thuộc UI library ngoài; icon `lucide-react` bundle offline.
- Theme `src/styles/theme.css`: biến CSS cho Light/Dark theo Flat Slate + Blue, thang màu severity (`CRITICAL #8B0000`, HIGH, MEDIUM, LOW, INFO, NONE) đồng bộ UI/đồ thị/Excel, typography Inter bundle.

### 8.2. Canvas DFD 2 tầng, Focus, ELK Web Worker & Fix 5

Pipeline trong `src/lib/diagram/layout.ts` + `elkGeometry.ts` + `elkWorker.ts`:

1. **DFD 2 tầng**: `dfd_overview.py` gom khối phức hợp khi `>=4` cluster con hoặc `>=2` cluster có luồng nội bộ (`cx:<hash>`, `is_complex`, `cluster_ids`, `child_cluster_count`, `member_count`, `attack_path_count`); Level 0 trả `level0.nodes/edges/boundaries` với `frameless: false` và `boundaries[]` khung Trust Boundary (`name/trust_boundary/cluster_ids/layers/cluster_count/member_count`), chỉ giữ cạnh cắt khối đã aggregate; Level 1 là cluster graph có `boundary_stubs` dedupe theo node/cụm đích khi mở sơ đồ con. **v2.3.1**: nếu một boundary chỉ chứa đúng 1 node phức hợp có tên trùng boundary (không phân biệt hoa/thường), layout không tạo frame mà gắn `integratedBoundary` cho node; node render đường biên nét đứt ôm sát + chip `TRUST BOUNDARY` (demo: `CORP.EVAT.LOCAL`, `app`; 8 frame + 2 integrated). Client chỉ cho drill-down ở Level 0 standard không Focus; subdiagram phức hợp dựng client-side từ `cluster_ids`, subdiagram cluster lấy API. **v2.3.2 (Spotlight & readability)**: `DiagramCanvas` có state `hoverNodeId`/`hoverEdgeId`/`pinnedSpotlight`; hover/click cạnh hoặc node ghim Spotlight (click nền trống hoặc `Esc` nhả), hover cạnh tô xanh `#2563eb`/`#60a5fa` dày 2.5px + viền 2 endpoint + overlay trên node/dưới nhãn, hover node giữ sáng node + cạnh liên quan (8 cạnh với `fw-edge`) + node lân cận, mờ cạnh/nhãn không liên quan `0.15` transition 150ms; Spotlight tắt khi Attack Path/What-If đang bật. Dây mặc định trung tính `#94a3b8` (nội vùng) / `#64748b` (cắt biên; Dark `#64748b`), casing `4.5px` màu nền `#f8fafc`/`#0f172a` (export `#ffffff`), Attack Path đỏ `#dc2626`; legend lấy đúng CSS variables. `orderNodesWithElk` đặt `elk.spacing.edgeEdge=20`, `elk.spacing.edgeNode=18` (+ layered variants); router lưới có làn `EDGE_LANE_GAP=18`, `COL_GAP=72`, `ROW_GAP=56`, `USAGE_PENALTY=14`, `LANE_PROXIMITY=6`; `buildExportSvgString` bỏ hit-path/overlay/endpoint, reset dim/stroke Spotlight và giữ casing trắng.
2. **Frame packing & Level 0**: nhóm node theo `trust_boundary` thành frame (cả Level 0 và Level 1); xếp shelf gọn theo vùng, kích thước node đo theo text thực tế (`measureNodeBox`, min 200/max 276, cao 68, đủ chỗ meta khối phức hợp `N thành phần · M đường tấn công`); khoảng cách tăng (`COL_GAP=40`, `ROW_GAP=40`, `FRAME_PAD=24`, `FRAME_GAP=56`, `BAND_GAP=64`) để nhãn không đè khung/node/nhãn khác.
3. **ELK Web Worker**: `elkWorker.ts` chạy `elkjs` bundled trong Web Worker, gắn `requestId` để bỏ kết quả cũ khi đổi mode/filter/Focus; `layout.ts` abort signal + fallback đồng bộ khi `Worker` không khả dụng (vitest/SSR). CSP có `worker-src 'self' blob:` ở cả backend và Nginx.
4. **Focus**: popover `Lọc ▾` chọn Crown Jewel (giữ node trên path tới Crown + hàng xóm 1-hop + cùng Trust Boundary) hoặc Trust Boundary (giữ toàn bộ node trong zone + node đầu kia của luồng cắt biên); pill `Đang lọc: <label> (<x>/<y> khối) ×`; mode `Attack Path` chỉ giữ cluster trên đường tấn công; xuất SVG/PNG dùng đúng layout đang xem.
5. **Orthogonal grid A\* router**: định tuyến cạnh theo lưới trực giao, tránh node/frame với vùng đệm stem; cổng ra/vào theo cạnh node; đoạn stem tối thiểu 16px; cấm cạnh cắt node hoặc cắt frame không hợp lệ; gộp cạnh trùng và nhãn cạnh đặt tại vị trí tối ưu.
6. **Fix 5 — Label placement & frame header**:
   - Frame có `headerMinWidth = titleWidth + badgeWidth + 24px` (tối thiểu đủ chỗ cho tiêu đề + badge số khối, không chồng lấn).
   - `resolveEdgeLabelPositions` nhận thêm danh sách `frames` và vùng cấm (`EdgeLabelFrame` gồm header + viền frame); nhãn cạnh không được giao với header/viền frame hoặc vượt ra ngoài mà không có khoảng đệm 6px.
   - **Nhãn cạnh v2.3.1**: `mergeParallelEdgeLabels` gộp cạnh song song cùng cặp `(source,target)` thành 1 nhãn (` · `, ` ×N`), clip 58 ký tự, cạnh phụ `displayLabel=""`; `resolveEdgeLabelPositions` tìm candidate dày theo segment (offset 4px tới 80, `tSteps` tăng khi có chồng lấn) + vòng tinh chỉnh 12 lượt; **frameClearance=10px** kiểm tra bounding box nhãn với 4 cạnh viền nét đứt (cả Trust Boundary tích hợp) để `labelNode=0`, `labelLabel=0`, `labelFrame=0`, `maxDistance ≤ 80`, `internalOutside=0`; `labelsAboveNodes=true`.
   - **CỔNG BIÊN**: `buildComplexBoundaryStubs` dedupe theo node đích (`outsideId`), gộp `directions`/`edge_labels`, pill `data-testid="boundary-stub-pill"` hiển thị `×N` khi nhiều luồng, title hướng hai chiều.
7. **Fit to view**: padding tối thiểu 12px; demo đạt 100% ở 1440px, 86% ở 1280px mở rộng, 64% ở 1024px và 95.8% khi thu gọn sidebar ở 1280px (≥90%); có nút `Vừa khung`, zoom ±, pan; viewport không cắt node (`clippedNodesViewport=0`).
8. **Modes**: `Tổng quan` (Level 0 Trust Boundary frames), `Attack Path` (chỉ cluster trên đường tấn công), `Thu gọn` (view report backend), điều khiển bằng `SegmentedControl` (`dfd-mode-control`). Không có Attack Tree.
9. **Tương tác**: hover làm nổi hàng xóm (tự reset khi đổi layout); click node/edge mở drawer (findings/xác minh trên, accordion `Tùy chỉnh thủ công` đóng mặc định); nhấp đúp khối mở Level 1 có breadcrumb `Tổng quan / <Tên phân hệ>` + Boundary Stub (có delay 220ms cho click đơn khối); toggle 3 lớp `Mạng`, `App/K8s`, `AD` trong popover `Lọc ▾`; nút `What-If`; overlay nét đứt xanh không đè legend; nút `...` gom lint, JSON, SVG/PNG/Draw.io, reset layout.
10. **Export**: `export.ts` clone SVG hiện tại, nhúng style/biến màu, nền trắng `#ffffff` (`--canvas: #ffffff`, bg rect, canvas fill), xuất SVG chuẩn báo cáo (không animation) và PNG 2x/3x qua Blob URL (không dùng server ngoài); tên tệp theo view (`evat-dfd-level0`, `evat-dfd-attack-path`, `evat-dfd-focus-*`, `evat-dfd-chi-tiet-*`, `evat-dfd-level1`); có ở cả menu `⋯` và dropdown `Xuất dữ liệu`; Draw.io lấy từ API.

### 8.3. Kiểm chứng hình học tự động

`scripts/verify_live.mjs` mở Chromium headless (Playwright), đăng nhập qua UI, thực hiện toàn bộ luồng và đo trực tiếp DOM SVG:

- `dangling=0` (mọi cạnh có đủ điểm nối), `shortStems=0` (đoạn nối tối thiểu), `edgeNode=0` (cạnh không cắt node), `clippedPaths=0`, `clippedNodes=0` (node không vượt viewport), `textOverflow=0` (chữ không tràn khỏi node, bỏ qua chip `TRUST BOUNDARY` tích hợp), `truncated=0` (không cắt chữ tên node), `labelNode=0`, `labelLabel=0` (nhãn không chồng nhau/không đè node), `labelFrame=0` (nhãn cách header/viền frame và viền Trust Boundary tích hợp ≥10px), `headerBadge=0`, `frameMinWidth=0`, `labelsAboveNodes=true`, `casings=16/16`, `neutral=16/16`, `blue=0`, `laneOverlaps=0`; zoom 1440/1280 mở rộng/1024 = 100%/86%/64%, 1280 thu gọn 95.8% (≥90%), `headerSingleRow1280=true`, `sidebarShiftPx=0`; nhãn Level 0 gộp 12/16 (5 nhãn gộp), `maxDistance=24`, `internalOutside=0`; kiểm tra thêm Sidebar active indicator khớp tâm dọc 5 tab (maxDiff=0.38px), thu gọn 240↔64px lưu localStorage + tooltip + canvas mở rộng; Spotlight hover/pin cạnh–node (Level 0/1, dark mode, Esc/click nền), Attack Path/What-If tắt Spotlight; ELK Web Worker `200` qua CSP `worker-src 'self' blob:`.
- Script cũng kiểm tra CSP (không dùng `page.waitForFunction` mặc định vì CSP chặn eval; thay bằng polling DOM qua `page.evaluate`), không external request, không console/page/HTTP/request error; kiểm tra download `.xlsx`/`.json`/`.drawio`, xóa dự án tạm 0 bản ghi/0 tệp mồ côi, `DEV_INFRA` read-only, `PLATFORM_ADMIN` 403.

## 9. Bảo mật

- **Xác thực**: JWT HS256, TTL 720 phút (cấu hình), token lưu `localStorage` (`evat_token`); mật khẩu băm `scrypt` với salt ngẫu nhiên; so sánh hằng thời gian.
- **Phân quyền**: dependency `require_project_reader`, `require_project_writer`, `require_audit_reader`; `PLATFORM_ADMIN` bị chặn ở mọi API dự án (`403 PLATFORM_ADMIN_NO_PROJECT_ACCESS`), `DEV_INFRA` bị chặn ghi (`403 READ_ONLY_ROLE`); UI ẩn/khóa hành động tương ứng và có trang `403` thân thiện.
- **RLS**: cô lập theo tenant + project; role runtime hạn chế quyền; test `test_rls_tenant_isolation` xác nhận tenant khác không đọc được dữ liệu; test addendum xác nhận `knowledge_overrides` và `evidence_attachments` cũng bị RLS FORCE.
- **Upload dữ liệu**: kiểm tra kích thước, zip-bomb, path traversal, file rỗng, Helm template thô; parser dùng `defusedxml`/`lxml` cấu hình an toàn; giới hạn kích thước trường dữ liệu.
- **Upload bằng chứng**: 10 MB hard cap, allowlist phần mở rộng/MIME, magic bytes, UTF-8/JSON validation, tên tệp an toàn, lưu ngoài web root, phục vụ qua route có auth + RLS, SHA-256 ghi DB/header, audit upload/xóa.
- **Sanitizer**: che secret trước khi lưu DB; không log secret; response không trả raw secret.
- **HTTP headers**: CSP `default-src 'self'; script-src 'self'; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`; API `Cache-Control: no-store`.
- **Audit**: đăng nhập, tạo/cập nhật/xóa dự án, đổi trạng thái, nạp dữ liệu, xác minh (đơn lẻ + bulk), xóa xác minh, xác nhận/bỏ luồng, ghi chú STRIDE, upload/xóa bằng chứng, override/merge node, snapshot, cập nhật cấu hình (feature flags, AI `settings.ai_updated` — không ghi secret)/người dùng/kho tri thức.
- **Kho tri thức**: upload JSON CVE→CWE giới hạn 2 MB / 5000 bản ghi, validate regex CVE/CWE, lưu theo tenant trong `knowledge_overrides` (RLS FORCE), audit `knowledge.override_updated`/`knowledge.override_deleted`; reset khôi phục bản mặc định đóng gói.

## 10. Triển khai & vận hành

- **Docker Compose** (`docker-compose.yml`): `postgres` (volume bền `evat_pgdata`, init role `evat_app`), `backend` (build `backend/Dockerfile`, chạy Alembic rồi uvicorn bằng user `evat` UID 10001, healthcheck `/api/v1/health`, volume `evat_evidence` gắn tại `${EVAT_EVIDENCE_DIR:-/data/evidences}`, thư mục được tạo + chown trong image), `frontend` (multi-stage Node build → Nginx 1.27 Alpine, cổng `${EVAT_HTTP_PORT:-8080}` → 80, proxy `/api` nội bộ).
- **Air-gapped**: build image ở máy có registry, `docker save`/`load`; runtime không gọi ra ngoài. Không cần Internet cho trình duyệt.
- **Cấu hình**: `.env.example` liệt kê biến (gồm `EVAT_EVIDENCE_DIR`); `EVAT_AUTO_MIGRATE=false` trong compose vì entrypoint đã chạy `alembic upgrade head`.
- **Local dev**: backend uvicorn cổng 8090 + Vite cổng 5173 (proxy `/api`), hoặc build SPA và bật `EVAT_SERVE_FRONTEND=true` để phục vụ cùng cổng; đặt `EVAT_EVIDENCE_DIR` tới thư mục ghi được.
- **Quan sát**: `/api/v1/health` trả trạng thái DB, số bảng FORCE RLS (10/10), cờ tính năng (gồm `ai_endpoint_configured`), phiên bản `2.3.3`; Admin → Tính năng & Sức khỏe hiển thị trực tiếp.

## 11. Kiểm thử

| Tầng | Công cụ | Phạm vi |
| --- | --- | --- |
| Unit backend | pytest | **62 tests**: Mapper STRIDE 3 tầng, ACL first-match/LPM/shadowing, entity resolver đa khóa + Fix 2, clustering/outlier + CỔNG BIÊN dedupe, ma trận tồn dư + Fix 4, validation, sanitizer, parsers (Nessus/K8s/Network package/AD/Host Audit/Architecture `evat.arch.v1` + legacy), Exploitable Pivot + `topology_status`, Remediation Planner (không `BLOCK_NODE`), What-If 6 hành động + Fix 1, TCVN mapper, knowledge override, xuất Excel 5 sheet/JSON/Draw.io, Level 0 `boundaries`, cấu hình AI (`GET/PUT /settings/ai`: mặc định/RBAC/che API key/audit/validate/prompt, Advisory dùng cấu hình đã lưu) |
| Integration API | pytest + TestClient + Postgres thật | Luồng nạp → graph → stride → verification → bulk → evidence → feedback → snapshot/retest → export; Manual Override 3 thao tác + re-ingest; RBAC 4 vai trò; RLS 10/10 + `knowledge_overrides`; xóa sạch `DRAFT/TEST` (0 bản ghi + 0 tệp); append-only `FINALIZED`; blind rename SHA-256; **v2.3.0**: bundle `.evat.zip` round-trip (override/STRIDE/bằng chứng gồm bằng chứng STRIDE) + tamper SHA/path traversal 422 + cleanup; Retest Diff Excel snapshot-to-snapshot/live/alias/404; round-trip Excel xác minh (hidden col, 2 cập nhật, audit 1 log, no-op, 422 all-or-nothing, thiếu cột 422, RBAC 403, FINALIZED 409); **v2.3.3**: settings AI RBAC/audit/validate/mask, health flags `ai_endpoint_configured` |
| Migration | Alembic + Postgres mới | `0001 → 0002` sạch: 10 bảng FORCE RLS + `knowledge_overrides`, cột mới, `evidence_attachments`, không `what_if_scenarios`, trigger append-only 10 bảng (v2.3.0/v2.3.3 không thêm migration) |
| Frontend | tsc, vitest | Typecheck, helper format, layout hình học (Fix 5: headerMinWidth, label frame avoidance), `8 passed` (2 tệp) |
| E2E live | Playwright | **143 checks** qua UI thật: 4 tài khoản, nạp 6 nguồn + architecture sample/prompt/warning, Level 0 Trust Boundary frames (8/8) + 2 integrated boundaries + complex + nhãn gộp + border clearance 10px + neutral/casing/legend + laneOverlaps=0 + Spotlight hover/ghim cạnh & node (Esc/nền trống, dark mode, Level 1) + Attack Path/What-If tắt Spotlight + Focus + Level 1 breadcrumb/CỔNG BIÊN dedupe + export PNG 2x/3x/SVG nền trắng từ dropdown `Xuất dữ liệu`, hình học 1440/1280/1024, zoom 100%/86%/64%, 1280 thu gọn ≥90%, header 1 hàng, sidebar cố định + popover/theme motion + active indicator 5 tab + icon rail 64px/tooltip/dark mode, Retest snapshot-to-snapshot/live + Retest Excel, Excel round-trip UI + lỗi 422, bundle UI import/export/delete, Remediation Planner + áp What-If 4 → 0 + overlay + JSON, What-If 6 hành động, TCVN disclaimer, STRIDE segmented tabs + evidence, bulk verification + audit, evidence upload/lightbox/delete, Manual Override trong accordion, xóa dự án 0 rows/0 orphan files, DEV_INFRA read-only, ELK worker qua CSP, runtime hygiene; **v2.3.3**: login centered, project card full-width, diagram `⋯` chỉ còn mục phụ, header Xác minh export trước `⋯`, motion bars/numbers ở Xác minh/Tổng quan, drawer copy gọn, override form 36px, settings 3 tab lưu bền/theme, DEV_INFRA chỉ đọc settings + API ghi 403 |
| Docker | docker compose | Build + stack sạch healthy `version=2.3.3` RLS 10/10, CSP `worker-src`, ELK worker 200, evidence vào volume, tồn tại sau restart backend, xóa sạch khi xóa dự án |
| Tĩnh | anti_hardcode_scan.py | 0 token dữ liệu mẫu, 0 eval/new Function, 0 URL/tài nguyên ngoài trong source + dist |

## 12. Quyết định thiết kế & giới hạn

- **EVAT thay tên SAC**: thương hiệu, logo, tiêu đề ứng dụng và tiền tố biến môi trường `EVAT_`; logic nghiệp vụ giữ nguyên đặc tả SAC v2 + ADDENDUM v2.1.0.
- **ADDENDUM v2.1.0**: bỏ Attack Tree, bỏ lưu What-If vào DB (chỉ engine in-memory + overlay + xuất JSON client), bỏ Word `.docx`, Manual Override giới hạn 3 thao tác; thêm Host Audit, parser mạng doanh nghiệp, evidence, bulk verification, TCVN disclaimer, knowledge override; siết Fix 1–5.
- **v2.3.3**: hoàn thiện UI theo 7 phản hồi và thêm Cài đặt AI 3 tab; lưu cấu hình AI trong `app_settings.ai_config` (không migration), API key chỉ ghi/che, RBAC `VA_LEAD`/`PLATFORM_ADMIN` sửa — `VA_ENGINEER`/`DEV_INFRA` chỉ đọc; AI Advisory dùng endpoint/model/prompt đã lưu, vẫn mặc định tắt + output `UNVERIFIED`; không đổi bất biến air-gap/RLS/append-only.
- **v2.3.2**: Spotlight hover/ghim cạnh–node (overlay trên node, nhãn trên cùng, opacity 0.15, 150ms, reduced-motion), dây mặc định trung tính + casing 4.5px cầu vượt, legend khớp màu, `elk.spacing.edgeEdge=20`/`edgeNode=18`, lưới làn 18px + phạt tái sử dụng, export PNG/SVG sạch Spotlight/hit-path; không đổi API/CSDL.
- **v2.3.1**: sửa active indicator Sidebar bằng đo ref/`ResizeObserver` + accent bar 2.5px, tái cấu trúc surface/thẻ dự án/nhóm menu/badge sống/icon rail 240↔64px/tooltip/footer gọn; Level 0 tích hợp Trust Boundary trùng tên vào node phức hợp (`integratedBoundary`, chip `TRUST BOUNDARY`) và khóa khoảng trống nhãn–viền nét đứt ≥10px; không đổi API/CSDL.
- **v2.3.0**: Trust Boundary frames ở Level 0 + gộp/khóa nhãn cạnh theo cặp node + CỔNG BIÊN dedupe theo node đích (gộp hai chiều) + xuất PNG 2x/3x nền trắng/SVG nền trắng chuẩn báo cáo đúng view từ `⋯` và dropdown; tinh gọn copy + layout 1360/gap-4/card `h-full` + `motion.tsx` (AnimatedNumber, SegmentedControl) + Sidebar indicator/popover/theme rotation + transition 180ms + dash chậm chỉ Attack Path/What-If; portable bundle `.evat.zip` có manifest SHA-256 và import tạo dự án mới `DRAFT`; Excel Retest Diff 5 sheet hỗ trợ `current_id`; round-trip nhập Excel xác minh qua cột ẩn `finding_ref_id` (422 all-or-nothing, 1 audit log). Không thêm migration/bảng, giữ nguyên RBAC/RLS/append-only/air-gap.
- **v2.2.0**: DFD 2 tầng (Level 0 frameless + complex block, Level 1 breadcrumb + Boundary Stub), Focus Crown Jewel/Trust Boundary, ELK Web Worker + CSP `worker-src`, Exploitable Pivot + `topology_status` + `INSUFFICIENT_TOPOLOGY`, Remediation Planner stateless tối đa 5 bước, schema `evat.arch.v1` + mẫu/prompt trích xuất, Excel 5 sheet với CF chỉ G/M, `HOST_AUDIT` label, TCVN `Cấp 1..5`, khử AI-slop giao diện (sidebar phẳng/header 1 hàng/accordion override/bỏ banner trùng).
- **Giao diện**: dùng hash router để đơn giản hóa triển khai tĩnh/air-gapped, không cần cấu hình rewrite phức tạp; Nginx vẫn có SPA fallback.
- **Canvas**: kết hợp frame packing tự viết + ELK ordering + orthogonal A* router thay vì để ELK tự vẽ toàn bộ, nhằm kiểm soát chặt khoảng cách/nhãn và đạt các kiểm chứng hình học (zoom ≥ 70%, không chồng lấn, không chạm viền/header frame) với dữ liệu mẫu dày.
- **AI Advisory**: chỉ là lớp gợi ý câu hỏi/nháp khi có endpoint nội bộ; không có kết luận tự động; output luôn `UNVERIFIED`; mặc định tắt.
- **Cloud/IaC**: ngoài phạm vi; giữ feature flag tắt sẵn và thông báo `422`/khóa trên UI.
- **Giới hạn hiện tại**: chưa có SSO/LDAP ngoài (dùng tài khoản nội bộ + JWT); parser Network hỗ trợ các mẫu cấu hình Cisco/FortiGate/Palo Alto phổ biến và YAML/JSON mô tả zone/rule (không phải trình phân tích cú pháp đầy đủ mọi phiên bản OS); Host Audit nhận Nessus Compliance/HardeningKitty/Lynis theo mẫu; TCVN 11930 chỉ là ánh xạ tham chiếu kỹ thuật sơ bộ, không thay thế đánh giá cấp độ chính thức; AI Advisory cần endpoint tương thích chat completions nội bộ.
