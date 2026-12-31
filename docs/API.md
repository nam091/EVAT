# EVAT v2.3.3 — Tài liệu API

- **Base URL**: `http://<host>:<port>/api/v1` (mặc định local `http://127.0.0.1:8090/api/v1`; Docker qua Nginx `http://localhost:8080/api/v1`).
- **OpenAPI/Swagger** (khi backend chạy): `/api/docs`, `/api/openapi.json`.
- **Xác thực**: `Authorization: Bearer <access_token>` lấy từ `POST /auth/login`.
- **Định dạng lỗi thống nhất**:

```json
{
  "detail": {
    "code": "VERIFICATION_INVALID",
    "message": "Bắt buộc nhập ghi chú bằng chứng (evidence_note) tối thiểu 3 ký tự.",
    "details": null
  }
}
```

- **Phân quyền**: `VA_LEAD` và `VA_ENGINEER` đọc/ghi dữ liệu dự án; `DEV_INFRA` chỉ đọc (`403 READ_ONLY_ROLE` khi ghi); `PLATFORM_ADMIN` chỉ dùng `/admin/*` và bị `403 PLATFORM_ADMIN_NO_PROJECT_ACCESS` ở mọi API dự án.
- **Phạm vi v2.3.3**: giữ toàn bộ bất biến v2.2.0 (không endpoint Attack Tree, không endpoint/bảng lưu What-If, không endpoint xuất Word `.docx`); bổ sung `GET /projects/{project_id}/bundle`, `POST /projects/import-bundle` (portable bundle `.evat.zip`), `GET /projects/{project_id}/export/retest-diff.xlsx` (+ alias `/retest-diff.xlsx`), `GET /projects/{project_id}/retest-diff?baseline_id=&current_id=`, `POST /projects/{project_id}/verifications/import-excel` (round-trip Excel xác minh), Level 0 có `boundaries` khung Trust Boundary và CỔNG BIÊN dedupe theo node/cụm đích. v2.3.2 chỉ bump phiên bản `2.3.2` (health) và thay đổi hiển thị DFD phía client (Spotlight, casing, tách làn, xuất báo cáo) — không thay đổi endpoint/schema. v2.3.3 bổ sung nhóm API `GET/PUT /settings/ai` (Provider AI, Prompt AI, Giao diện; lưu `app_settings.ai_config`, che API key, RBAC sửa/chỉ đọc) và nâng cấp giao diện (Login/Dự án/Drawer/form/menu/animation) — không thêm bảng/migration.

## 1. Health & Auth

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/health` | Công khai | Trạng thái DB, RLS **10 bảng dự án**, phiên bản `2.3.3`, feature flags |
| `POST` | `/auth/login` | Công khai | Đăng nhập, trả JWT + thông tin người dùng |
| `GET` | `/auth/me` | Đã đăng nhập | Thông tin người dùng + flags + phiên bản |
| `GET` | `/auth/demo-accounts` | Công khai | Danh sách tài khoản demo (khi `EVAT_SEED_DEMO_USERS=true`) |
| `POST` | `/auth/logout` | Đã đăng nhập | Ghi audit đăng xuất |

**Ví dụ đăng nhập**

```http
POST /api/v1/auth/login
Content-Type: application/json

{"username": "lead", "password": "Evat@2026"}
```

```json
{
  "access_token": "<jwt>",
  "token_type": "bearer",
  "expires_in": 43200,
  "user": {
    "id": "<uuid>",
    "username": "lead",
    "display_name": "Trưởng nhóm VA",
    "email": "lead@evat.example",
    "role": "VA_LEAD",
    "tenant_id": "<uuid>",
    "tenant_name": "EVAT Demo"
  }
}
```

**Health mẫu (v2.3.3)**

```json
{
  "status": "ok",
  "db": true,
  "version": "2.3.3",
  "app_name": "EVAT — Evidence-based Vulnerability Assessment & Threat modeling",
  "rls_enabled_tables": 10,
  "rls_expected_tables": 10,
  "rls_forced_all": true,
  "flags": {"enable_cloud_iac": false, "enable_ai_advisory": false, "ai_endpoint_configured": false},
  "error": null
}
```

## 2. Dự án & Nạp dữ liệu

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects` | Đọc dự án | Liệt kê dự án (kèm counts) |
| `POST` | `/projects` | Ghi dự án | Tạo dự án (`name`, `code?`, `description?`, `status?`, `crown_jewel_roles?`) — trả `201` |
| `GET` | `/projects/{project_id}` | Đọc dự án | Chi tiết dự án |
| `PATCH` | `/projects/{project_id}` | Ghi dự án | Sửa tên/mô tả/crown jewel roles (chặn nếu `FINALIZED`) |
| `POST` | `/projects/{project_id}/status` | Ghi dự án | Đổi trạng thái `DRAFT/ACTIVE/TEST/FINALIZED` |
| `DELETE` | `/projects/{project_id}` | Ghi dự án | Xóa sạch dự án `DRAFT/TEST` (0 bản ghi + 0 tệp bằng chứng); `FINALIZED` → `409 PROJECT_FINALIZED` |
| `GET` | `/projects/{project_id}/bundle` | Đọc dự án | Xuất portable bundle `.evat.zip` (manifest + project + bằng chứng); header `Content-Disposition` và `X-EVAT-Bundle-Filename` |
| `POST` | `/projects/import-bundle` | Ghi dự án | Nhập bundle `.evat.zip` (`multipart/form-data`, trường `file`); luôn tạo dự án mới `DRAFT` cùng tenant — trả `201` |
| `GET` | `/projects/{project_id}/audit-logs` | Đọc audit dự án | Audit log của dự án (chỉ `VA_LEAD`/`VA_ENGINEER`; `DEV_INFRA` nhận `403 AUDIT_FORBIDDEN`; admin dùng `/admin/audit-logs`) |
| `GET` | `/projects/{project_id}/ingest/batches` | Đọc dự án | Lịch sử các batch nạp |
| `POST` | `/projects/{project_id}/ingest/nessus` | Ghi dự án | Upload `.nessus` (`multipart/form-data`, trường `file`) |
| `POST` | `/projects/{project_id}/ingest/k8s` | Ghi dự án | Upload K8s snapshot/manifest (`file`, `source_mode=auto\|LIVE_SNAPSHOT\|STATIC_MANIFEST`) |
| `POST` | `/projects/{project_id}/ingest/network` | Ghi dự án | Upload cấu hình mạng YAML/JSON/Cisco ASA/IOS/FortiGate `.conf`/Palo Alto `.xml`/CSV/ZIP (`file`) |
| `POST` | `/projects/{project_id}/ingest/ad` | Ghi dự án | Upload BloodHound JSON/ZIP (`file`) |
| `POST` | `/projects/{project_id}/ingest/host-audit` | Ghi dự án | Upload Host Audit: Nessus Compliance `.nessus`, HardeningKitty JSON, Lynis CSV (`file`) |
| `POST` | `/projects/{project_id}/ingest/architecture` | Ghi dự án | Upload kiến trúc `evat.arch.v1` YAML/JSON hoặc YAML `nodes`/`edges` cũ (`file`); lỗi schema trả `422 ARCHITECTURE_SCHEMA_INVALID` kèm `details[{path,message}]` |
| `GET` | `/architecture/sample` | Đọc dự án | Tải YAML mẫu `evat.arch.v1` (`Content-Disposition: attachment`) |
| `GET` | `/architecture/extraction-prompt` | Đọc dự án | Prompt trích xuất kiến trúc từ ảnh, cấm bịa IP/port/TLS/Auth |

**Tạo dự án**

```http
POST /api/v1/projects
Authorization: Bearer <token>

{"name": "Demo EVAT", "code": "EVAT-DEMO", "description": "Mô tả", "crown_jewel_roles": ["Database"]}
```

**Kết quả nạp Host Audit mẫu (rút gọn)**

```json
{
  "batch_id": "<uuid>",
  "source_kind": "HOST_AUDIT",
  "source_mode": "HOST_AUDIT",
  "filename": "hardeningkitty.json",
  "stats": {
    "nodes_created": 1,
    "nodes_updated": 0,
    "edges_created": 0,
    "edges_updated": 0,
    "findings_created": 2,
    "findings_updated": 0,
    "failed_checks": 2,
    "source_mode": "HOST_AUDIT",
    "hosts": 1
  },
  "warnings": [],
  "created_at": "2026-12-29T17:00:00+00:00"
}
```

**Schema `evat.arch.v1` (ingest architecture)**

- Top-level bắt buộc: `schema_version: evat.arch.v1`, `origin: AI_EXTRACTED | DIAGRAM_IMPORTED | MANUAL_VERIFIED`, `trust_boundaries[]`, `components[]`, `dataflows[]`.
- `components[]`: bắt buộc `id`, `name`, `kind`, `role_tech`, `trust_boundary` (trỏ tới id boundary); tùy chọn `ips`, `cidrs`, `hostname`, `ad_domain`, `is_crown_jewel`, `layer`, `zone`, `description`, `attributes`.
- `dataflows[]`: bắt buộc `source`, `target`, `protocol`, `port` (1–65535), `has_tls`, `has_auth`, `provenance`; với origin `AI_EXTRACTED`/`DIAGRAM_IMPORTED`, flow không phải `MANUAL_VERIFIED` bắt buộc `provenance: INFERRED`.
- Lỗi schema/semantic (id trùng, boundary không tồn tại, IP/CIDR sai, flow source/target không tồn tại, self-loop, provenance sai) trả `422`:

```json
{"detail": {"code": "ARCHITECTURE_SCHEMA_INVALID", "message": "Dữ liệu kiến trúc không hợp lệ theo schema evat.arch.v1: …", "details": [{"path": "/components/0/role_tech", "message": "Thiếu trường bắt buộc 'role_tech'."}]}}
```

- Ingest `AI_EXTRACTED`/`DIAGRAM_IMPORTED` sinh warning `EXTRACTED_DATA_NEEDS_CONFIRMATION` với message `"Dữ liệu trích xuất từ sơ đồ — cần xác nhận thực tế"`; YAML cũ `nodes`/`edges` vẫn được hỗ trợ.

**Mã lỗi thường gặp**: `PROJECT_CODE_EXISTS` (409), `PROJECT_FINALIZED` (409), `FILE_TOO_LARGE` (422), `ZIP_BOMB` (422), `ZIP_PATH_TRAVERSAL` (422), `VALIDATION_ERROR` (422), `NOT_FOUND` (404), `PLATFORM_ADMIN_NO_PROJECT_ACCESS` (403), `READ_ONLY_ROLE` (403).

**Portable bundle `.evat.zip` (v2.3.0)**

```text
manifest.json                 schema evat.bundle.v1, app_version, exported_at, counts, files[{path,size_bytes,sha256}]
project.json                  schema evat.bundle.project.v1: project metadata + nodes + edges + findings
                              + verifications + manual_overrides + stride_assessments + snapshots + evidences + counts
evidences/<evidence_id><ext>  nội dung bằng chứng gốc (tối đa 10 MB/tệp)
```

- Xuất: `VA_LEAD`/`VA_ENGINEER`/`DEV_INFRA` được đọc; `PLATFORM_ADMIN` → `403`.
- Nhập: chỉ `VA_LEAD`/`VA_ENGINEER`; kiểm tra ZIP hợp lệ, giới hạn entry/tổng dung lượng/tỷ lệ nén (zip-bomb), chặn đường dẫn tuyệt đối/`..`/symlink/trùng tên/tệp ngoài danh mục, kiểm tra SHA-256 và kích thước từng tệp theo manifest + SHA bằng chứng trong `project.json`, validate node/edge/finding/verification/STRIDE/snapshot/evidence. Lỗi trả `422 BUNDLE_INVALID` / `BUNDLE_INTEGRITY_ERROR` / `BUNDLE_ZIP_BOMB` (hoặc `413 BUNDLE_TOO_LARGE`) và không tạo dự án.
- Luôn tạo dự án **mới** trạng thái `DRAFT` cùng tenant hiện tại, mã dự án tự động thêm hậu tố (`-IMP`, `-IMP2`, …) nếu trùng; không ghi đè dự án hiện có. Khôi phục `manual_overrides`, verifications, STRIDE (map UUID mới), snapshots, bằng chứng (tên lưu mới + SHA-256); ghi 1 audit `project.bundle_imported`.
- Response `201`: `project` (đã serialize kèm counts), `imported{nodes,edges,findings,verifications,stride_assessments,snapshots,evidences}`, `manifest{schema,app_version,exported_at,files}`, `source_filename`.

## 3. Bằng chứng đính kèm (Evidence)

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `POST` | `/projects/{project_id}/evidences` | Ghi dự án | Upload bằng chứng (`multipart/form-data`: `file` + `finding_ref_id` hoặc `stride_assessment_id`) — trả `201` |
| `GET` | `/projects/{project_id}/evidences` | Đọc dự án | Liệt kê bằng chứng; query `finding_ref_id`, `stride_assessment_id` |
| `GET` | `/projects/{project_id}/evidences/{evidence_id}/content` | Đọc dự án | Tải nội dung tệp (inline, header `X-Evidence-SHA256`) |
| `DELETE` | `/projects/{project_id}/evidences/{evidence_id}` | Ghi dự án | Xóa bằng chứng + tệp vật lý (chặn nếu `FINALIZED`) |

**Quy tắc upload**

- Định dạng: `.png`, `.jpg`, `.jpeg`, `.webp`, `.txt`, `.log`, `.json`, `.csv`, `.pdf`.
- Kích thước tối đa **10 MB** (hard cap; `EVAT_MAX_EVIDENCE_BYTES` có thể thấp hơn); rỗng → `422 EMPTY_FILE`; quá cỡ → `413 EVIDENCE_TOO_LARGE`.
- Kiểm tra MIME khớp phần mở rộng (`422 MIME_MISMATCH`), magic bytes ảnh/PDF, UTF-8 và JSON hợp lệ cho tệp text (`422 INVALID_MAGIC_BYTES`), tên tệp chống path traversal (`422 INVALID_FILENAME`).
- Bắt buộc gắn với `finding_ref_id` hoặc `stride_assessment_id` (`422 EVIDENCE_TARGET_REQUIRED`); target không tồn tại → `404 FINDING_NOT_FOUND` / `STRIDE_TARGET_NOT_FOUND`.
- Response gồm `id`, `project_id`, `finding_ref_id`, `stride_assessment_id`, `filename`, `content_type`, `size_bytes`, `sha256`, `uploaded_by`, `created_at`, `content_url`; ghi audit `evidence.uploaded` / `evidence.deleted`.

## 4. Đồ thị, sơ đồ & Manual Override

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects/{project_id}/graph` | Đọc dự án | Payload sơ đồ: `nodes` (khối/outlier Level 1), `edges`, `boundaries`, `layers`, `level0` (DFD Level 0 có `frameless: false`, `boundaries[]` khung Trust Boundary gồm `name/trust_boundary/cluster_ids/layers/cluster_count/member_count` và khối phức hợp `is_complex`), `topology_status`, `attack_paths`, `lint`, `stats`. Query: `layers=NETWORK,APP_K8S,AD`, `view=standard\|report` |
| `GET` | `/projects/{project_id}/graph/clusters/{cluster_id}` | Đọc dự án | Subdiagram chi tiết các thành phần trong khối gom, kèm `boundary_stubs` đã dedupe theo node/cụm đích (`direction: in\|out\|both`, `directions`, `edge_labels`, `count`) |
| `GET` | `/projects/{project_id}/graph/node?key=<node_key>` | Đọc dự án | Chi tiết node (finding, luồng, ngữ cảnh) |
| `POST` | `/projects/{project_id}/flows/provenance` | Ghi dự án | Xác nhận/bỏ/mở lại luồng suy luận |
| `PATCH` | `/projects/{project_id}/graph/nodes/{node_key}` | Ghi dự án | Manual Override Crown Jewel và/hoặc Trust Boundary/Zone |
| `POST` | `/projects/{project_id}/graph/merge-nodes` | Ghi dự án | Gộp 2 node bị tách nhầm |

**Xác nhận luồng `[Inferred]`**

```json
POST /api/v1/projects/{project_id}/flows/provenance
{"edge_ids": ["<edge_uuid>"], "action": "CONFIRM", "note": "Đã đối chiếu cấu hình ingress"}
```

`action`: `CONFIRM` (chuyển `OBSERVED` + `CONFIRMED`), `DISMISS` (status `DISMISSED`), `REOPEN` (status `ACTIVE`). Ghi audit `flow.provenance_updated`; dự án `FINALIZED` trả `409 PROJECT_FINALIZED`.

**Manual Override (đúng 3 thao tác)**

```json
PATCH /api/v1/projects/{project_id}/graph/nodes/{node_key}
{
  "is_crown_jewel": true,
  "crown_jewel_reason": "Cơ sở dữ liệu khách hàng trọng yếu",
  "trust_boundary": "DMZ",
  "zone": "DMZ"
}
```

- Chỉ chấp nhận các trường `is_crown_jewel`, `crown_jewel_reason`, `trust_boundary`, `zone`; trường khác → `422 INVALID_OVERRIDE_FIELDS`.
- `trust_boundary`/`zone` từ 1–120 ký tự; cần ít nhất một trường override (`422 NO_OVERRIDE_FIELDS`).
- Lưu `manual_overrides` để re-ingest không ghi đè; đổi Trust Boundary tính lại `is_boundary_crossing` các cạnh liên quan; ghi audit `graph.node_overridden`.

```json
POST /api/v1/projects/{project_id}/graph/merge-nodes
{"source_key": "host:...", "target_key": "host:..."}
```

- Chuyển edge/finding, gộp cạnh trùng, bỏ self-loop, hợp nhất `layers`, `manual_overrides`, `merged_from_keys`; re-ingest map node nguồn về node đích.
- Response: `merged`, `source_key`, `target_key`, `moved_edges`, `merged_edges`, `removed_self_loops`, `moved_findings`, `merged_from_keys`, `target`.
- Lỗi: `422 INVALID_MERGE`, `404 NODE_NOT_FOUND`, `409 PROJECT_FINALIZED`; ghi audit `graph.nodes_merged`.

## 5. Xác minh bằng chứng, Bulk & rủi ro tồn dư

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects/{project_id}/findings` | Đọc dự án | Danh sách finding + verification + residual. Query: `domain`, `status`, `severity`, `search`, `include_inactive` |
| `GET` | `/projects/{project_id}/verifications` | Đọc dự án | Tương tự `/findings` (dùng cho màn Xác minh) |
| `GET` | `/projects/{project_id}/verifications/summary` | Đọc dự án | Tổng hợp trạng thái, residual counts, độ phủ, điểm rủi ro |
| `POST` | `/projects/{project_id}/verifications` | Ghi dự án | Tạo/cập nhật xác minh cho finding |
| `POST` | `/projects/{project_id}/verifications/bulk` | Ghi dự án | Xác minh hàng loạt all-or-nothing theo danh sách ref hoặc bộ lọc |
| `PATCH` | `/projects/{project_id}/verifications/{verification_id}` | Ghi dự án | Sửa xác minh; tính lại `lateral_movement_warning` từ structured flags (Fix 4) |
| `DELETE` | `/projects/{project_id}/verifications/{verification_id}` | Ghi dự án | Xóa xác minh, finding về `UNVERIFIED` |
| `POST` | `/projects/{project_id}/verifications/preview` | Đọc dự án | Xem trước `residual_severity`/`effective_exposure` không ghi DB |
| `POST` | `/projects/{project_id}/verifications/import-excel` | Ghi dự án | Nhập lại Excel xác minh từ sheet `Bảng 3 lớp` (cột ẩn `finding_ref_id`); cập nhật theo giao dịch tất cả-hoặc-không |

**Tạo xác minh**

```json
POST /api/v1/projects/{project_id}/verifications
{
  "finding_ref_id": "b5721cd35e392687cf768018",
  "status": "MITIGATED_BY_CONTROL",
  "compensating_control_type": "SEGMENTATION",
  "evidence_note": "Đã cô lập VLAN quản trị và bắt buộc truy cập qua jump host; xác nhận bằng phiên RDP thử nghiệm."
}
```

```json
{
  "verification": {
    "id": "<uuid>",
    "finding_ref_id": "b5721cd35e392687cf768018",
    "status": "MITIGATED_BY_CONTROL",
    "compensating_control_type": "SEGMENTATION",
    "original_severity": "HIGH",
    "residual_severity": "MEDIUM",
    "effective_exposure": "FILTERED_INTERNAL",
    "lateral_movement_warning": true,
    "evidence_note": "…"
  },
  "finding": {"finding_ref_id": "…", "severity": "HIGH", "residual_severity": "MEDIUM", "verification_status": "MITIGATED_BY_CONTROL"},
  "feedback": {"paths_before": 7, "paths_after": 7, "eliminated_count": 0, "bypass_warning": true, "message": "Chưa triệt tiêu đường tấn công nào, còn 7 đường tấn công sống sót."}
}
```

Quy tắc validation (`422 VERIFICATION_INVALID`):

- `status` ∈ `UNVERIFIED | CONFIRMED | MITIGATED_BY_CONTROL | FALSE_POSITIVE | NOT_APPLICABLE`.
- `evidence_note` bắt buộc ≥ 3 ký tự.
- `MITIGATED_BY_CONTROL` bắt buộc `compensating_control_type` ∈ `SEGMENTATION | K8S_NETWORK_POLICY | PERIMETER_FIREWALL | WAF | MTLS_AUTH | INTERNAL_ONLY | OTHER`.
- `original_severity` luôn đọc từ DB; `lateral_movement_warning` luôn tính lại từ structured flags ở POST/PATCH/PUT.
- Ma trận hạ bậc xem [ARCHITECTURE.md §6](ARCHITECTURE.md#6-xác-minh-bằng-chứng--ma-trận-tồn-dư-menu-4).

**Xác minh hàng loạt**

```json
POST /api/v1/projects/{project_id}/verifications/bulk
{
  "finding_ref_ids": ["<ref1>", "<ref2>"],
  "status": "MITIGATED_BY_CONTROL",
  "compensating_control_type": "SEGMENTATION",
  "evidence_note": "Phân vùng cách ly đã xác nhận cho cả lô.",
  "evidence_ref": "CHG-2026-001"
}
```

- Có thể truyền `finding_ref_ids` hoặc bộ lọc (`vuln_id`, `cve`, `source_domain`, `asset_keys`); thiếu cả hai → `422 BULK_FILTER_REQUIRED`; không khớp finding → `422 BULK_NO_FINDINGS`; ref không tồn tại/ngừng hoạt động → `422 FINDINGS_NOT_FOUND`.
- All-or-nothing: validate toàn bộ trước khi ghi; lỗi trả `422` và không thay đổi dữ liệu.
- Response: `total`, `created_count`, `updated_count`, `findings`, `feedback`; ghi audit `verification.bulk_recorded`.

**Preview tồn dư**

```json
POST /api/v1/projects/{project_id}/verifications/preview
{"original_severity": "MEDIUM", "status": "MITIGATED_BY_CONTROL", "compensating_control_type": "SEGMENTATION", "lateral_movement_warning": false}
```

**Round-trip Excel xác minh (v2.3.0)**

```http
POST /api/v1/projects/{project_id}/verifications/import-excel
Content-Type: multipart/form-data

file=@evat-EVAT-DEMO-findings.xlsx
```

- Đọc sheet `Bảng 3 lớp`; yêu cầu các cột `finding_ref_id` (cột ẩn 19/S do exporter tạo), `Trạng thái xác minh`, `Bằng chứng xác minh`, `Kiểm soát bù`.
- Chấp nhận nhãn tiếng Việt hoặc mã trạng thái chuẩn; bỏ qua dòng `Chưa xác minh` không có ghi chú và chưa có verification; bỏ qua dòng không thay đổi. Kiểm tra toàn bộ trước khi ghi; nếu có lỗi trả `422 EXCEL_IMPORT_INVALID` với message `Excel có N dòng lỗi, chưa cập nhật dữ liệu nào: …` và `details{error_count, errors[]}`, không sửa bản ghi nào.
- Tệp > 15 MB → `413 EXCEL_TOO_LARGE`; thiếu cột bắt buộc → `422 EXCEL_IMPORT_INVALID`; dự án `FINALIZED` → `409 PROJECT_FINALIZED`; `DEV_INFRA`/`PLATFORM_ADMIN` → `403`.
- Cập nhật trong 1 transaction, tính lại `residual_severity`/`effective_exposure`, chạy mô phỏng feedback 1 lần, ghi 1 audit `verification.excel_imported`. Response: `updated_count`, `created_count`, `changed_existing_count`, `unchanged_count`, `no_verification_unverified`, `empty_rows`, `finding_ref_ids`, `verifications`, `findings`, `feedback`.

## 6. STRIDE & AI Advisory

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects/{project_id}/stride` | Đọc dự án | Ma trận STRIDE: `rows` (node cluster + flow, có `layers`), `cells` (`auto`, `manual_note`, `manual_result`, `guided_prompts`, `evidences`, `assessment_id`, `status`), `summary`, `unmapped_findings` |
| `PUT` | `/projects/{project_id}/stride/notes` | Ghi dự án | Lưu/xóa ghi chú thủ công cho một ô |
| `POST` | `/projects/{project_id}/stride/advisory` | Ghi dự án | Gọi AI Advisory (chỉ khi bật cờ + có endpoint nội bộ) |

**Lưu ghi chú thủ công**

```json
PUT /api/v1/projects/{project_id}/stride/notes
{
  "target_type": "FLOW",
  "target_key": "ce:0133f6d90ffa",
  "stride_category": "S",
  "manual_note": "Cần đối chiếu rule NAT và giới hạn nguồn truy cập quản trị fw-edge.",
  "manual_result": "NEEDS_REVIEW"
}
```

- `target_type`: `NODE_CLUSTER | FLOW`; `stride_category`: `S | T | R | I | D | E`.
- `manual_result` (tùy chọn): `NEEDS_REVIEW | MITIGATED | ACCEPTED_RISK | NOT_APPLICABLE` (hoặc rỗng).
- Gửi `manual_note` rỗng để xóa ghi chú. Ghi audit `stride.note_saved` / `stride.note_cleared`.
- Ô có `assessment_id` dùng để gắn bằng chứng qua `POST /evidences` với `stride_assessment_id`.
- `POST /stride/advisory`: khi cờ tắt → `403 AI_ADVISORY_DISABLED`; thiếu endpoint → `422 AI_NOT_CONFIGURED`; kết quả luôn gắn `UNVERIFIED`. Endpoint/model/API key/timeout/temperature/max_tokens và prompt lấy từ `GET/PUT /settings/ai` (lưu `app_settings.ai_config`; fallback biến môi trường `EVAT_AI_*` khi chưa lưu); prompt hỗ trợ các biến `{component}`, `{kind}`, `{trust_boundary}`, `{category}`, `{guided_prompts}`, `{evidence}`.

## 7. What-If (stateless, không lưu CSDL)

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `POST` | `/projects/{project_id}/simulate/what-if` | Đọc dự án | Mô phỏng kịch bản trong bộ nhớ, không ghi DB/audit |

**Hành động hỗ trợ (đúng 6 loại)**

```json
POST /api/v1/projects/{project_id}/simulate/what-if
{
  "actions": [
    {"type": "BLOCK_NODE", "node_key": "<cluster_id hoặc node_key>"},
    {"type": "BLOCK_EDGE", "edge_key": "<edge_key>"},
    {"type": "PATCH_FINDING", "finding_ref_id": "<finding_ref_id>"},
    {"type": "PATCH_CVE", "cve": "CVE-2021-44228"},
    {"type": "PATCH_NODE_EXPLOITS", "node_key": "<cluster_id hoặc node_key>"},
    {"type": "APPLY_CONTROL", "control": "SEGMENTATION", "from_boundary": "External", "to_boundary": "DMZ"}
  ]
}
```

- `PATCH_FINDING` cũng nhận `vuln_id`; `PATCH_CVE` nhận `cve` hoặc `vuln_id`; `PATCH_NODE_EXPLOITS` gom toàn bộ finding active trên node/cluster, đặt `PATCHED` và xóa các cờ pivot (`privileged`, `host_network`, `dcsync`, …) khỏi node; `APPLY_CONTROL` chỉ nhận `SEGMENTATION` hoặc `K8S_NETWORK_POLICY` với 2 Trust Boundary khác nhau.
- Lỗi: `422 WHAT_IF_NO_ACTIONS`, `422 INVALID_WHAT_IF_ACTION`, `422 WHAT_IF_TARGET_NOT_FOUND`.
- Response (rút gọn): `actions`, `changed_counts`, `topology_status`, `topology_insufficient_reasons`, `paths_before`, `paths_after`, `paths_eliminated`, `eliminated_paths`, `remaining_paths`, `new_paths`, `exposure_reduction_pct`, `crown_jewels_protected`, `crown_jewels_still_exposed`, `risk_score_before`, `risk_score_after`, `risk_score_reduction_pct`, `bypass_detected`, `bypass_warning`, `new_top_choke_points`, `message`.
- Không có endpoint lưu/đọc lịch sử kịch bản; UI xuất JSON phía client.

**Remediation Planner (stateless, tất định, tối đa 5 bước)**

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `POST` | `/projects/{project_id}/simulate/remediation-plan` | Đọc dự án | Trả lộ trình tối ưu `paths_eliminated / effort_weight` (LOW=1, MEDIUM=2, HIGH=3); không ghi DB/audit |

```json
POST /api/v1/projects/{project_id}/simulate/remediation-plan
{
  "topology_status": "OK",
  "topology_insufficient_reasons": [],
  "paths_before": 4,
  "paths_after": 0,
  "total_paths_eliminated": 4,
  "exposure_reduction_pct": 100.0,
  "max_steps": 5,
  "steps": [
    {
      "step": 1,
      "action": {"type": "BLOCK_EDGE", "edge_key": "e:…"},
      "action_type": "BLOCK_EDGE",
      "title": "Thu hồi quyền AD: chặn GenericAll (WEBADMIN → DOMAIN ADMINS)",
      "effort": "LOW",
      "effort_label": "Thấp",
      "paths_eliminated": 3,
      "paths_remaining": 1,
      "cumulative_reduction_pct": 75.0,
      "metadata": {"edge_key": "e:…", "edge_label": "GenericAll"}
    }
  ],
  "remaining_paths": [],
  "message": "Lộ trình tối ưu gồm 2 bước, triệt tiêu toàn bộ 4 đường tấn công (giảm 100%)."
}
```

- Chỉ sinh candidate `BLOCK_EDGE` (AD `ADMIN_TO`/`DCSYNC`/`GENERIC_ALL` hoặc rule WAN mở cổng quản trị), `PATCH_NODE_EXPLOITS`, `PATCH_CVE`, `APPLY_CONTROL` (`K8S_NETWORK_POLICY`/`SEGMENTATION`); **không bao giờ sinh `BLOCK_NODE`** và không vá node transit/crown jewel (Firewall/Router/Switch/Domain/External/Crown).
- `PATCH_NODE_EXPLOITS` gom nhiều lỗ hổng trên cùng node thành một bước; nhãn nỗ lực `Thấp`/`Trung bình`/`Cao`; nếu topology thiếu dữ liệu trả `topology_status=INSUFFICIENT_TOPOLOGY` và message `"Chưa đủ dữ liệu topology để mô phỏng đường tấn công."`.
- Có thể truyền toàn bộ `steps[].action` vào `POST /simulate/what-if` để kiểm chứng kết quả. Không lưu kịch bản.

## 8. Tổng quan, TCVN, Snapshot, Retest & Xuất dữ liệu

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects/{project_id}/kpi` | Đọc dự án | KPI 3 lớp: `summary`, `attack`, `graph`, `snapshots`, `project` |
| `GET` | `/projects/{project_id}/tcvn` | Đọc dự án | Ánh xạ tham chiếu TCVN 11930:2017: 4 nhóm, 5 cấp độ, disclaimer bắt buộc |
| `GET` | `/projects/{project_id}/snapshots` | Đọc dự án | Danh sách snapshot |
| `POST` | `/projects/{project_id}/snapshots` | Ghi dự án | Tạo snapshot (`label`, `kind=BASELINE\|RETEST`) |
| `GET` | `/projects/{project_id}/retest-diff?baseline_id=<id>&current_id=<id?>` | Đọc dự án | Diff baseline với trạng thái hiện tại hoặc với snapshot khác (`current_id`); `current` kèm metadata snapshot hoặc `{label:"Trạng thái hiện tại",kind:"LIVE",live:true}` |
| `GET` | `/projects/{project_id}/export/findings.json` | Đọc dự án | Tải JSON chuẩn hóa 3 lớp (có `tcvn_disclaimer`) |
| `GET` | `/projects/{project_id}/export/findings.xlsx` | Đọc dự án | Tải Excel `.xlsx` đúng 5 sheet |
| `GET` | `/projects/{project_id}/export/excel` | Đọc dự án | Alias Excel cùng nội dung, tên file `evat-<code>-report.xlsx` |
| `GET` | `/projects/{project_id}/export/diagram.drawio` | Đọc dự án | Tải Draw.io XML |
| `GET` | `/projects/{project_id}/export/retest-diff.xlsx?baseline_id=<id>&current_id=<id?>` | Đọc dự án | Tải Retest Diff Excel 5 sheet (snapshot-to-snapshot hoặc snapshot-to-live); `baseline_id` bắt buộc |
| `GET` | `/projects/{project_id}/retest-diff.xlsx?baseline_id=<id>&current_id=<id?>` | Đọc dự án | Alias Retest Diff Excel cùng nội dung, tên file `evat-<code>-retest-diff.xlsx` |

**TCVN 11930:2017 (tham chiếu sơ bộ)**

```json
GET /api/v1/projects/{project_id}/tcvn
{
  "standard": "TCVN 11930:2017",
  "title": "TCVN 11930:2017: Yêu cầu cơ bản về an toàn hệ thống thông tin theo cấp độ",
  "disclaimer": "Ánh xạ tham chiếu kỹ thuật (sơ bộ)",
  "groups": [
    {"id": "NETWORK", "name": "An toàn mạng", "status": "AT_RISK", "status_label": "Cần ưu tiên", "total": 2, "unresolved": 2, "high_critical": 0, "residual_risk_score": 3.0}
  ],
  "levels": [{"level": 1, "unresolved": 11}, {"level": 2, "unresolved": 17}, {"level": 3, "unresolved": 11}, {"level": 4, "unresolved": 2}, {"level": 5, "unresolved": 3}],
  "overall": {"status": "AT_RISK", "status_label": "Cần ưu tiên", "total_findings": 45, "unresolved": 44, "compliant_groups": 0, "total_groups": 4, "unassigned": 0, "highest_level": 5}
}
```

- Trạng thái nhóm: `COMPLIANT` → `Chưa có phát hiện`, `PARTIAL` → `Cần rà soát`, `AT_RISK` → `Cần ưu tiên`.
- Không có trường/tỷ lệ `% tuân thủ TCVN 11930`; disclaimer xuất hiện cả trong JSON và Excel.

**Tạo snapshot**

```json
POST /api/v1/projects/{project_id}/snapshots
{"label": "Baseline trước đánh giá", "kind": "BASELINE"}
```

**Retest diff (rút gọn, số liệu demo v2.3.3)**

```json
{
  "baseline": {"id": "<uuid>", "label": "Baseline trước đánh giá", "kind": "BASELINE", "summary": {"findings": 45, "paths": 4, "critical_high": 18}},
  "current": {"label": "Retest sau xác minh", "kind": "RETEST", "summary": {"findings": 45, "paths": 4, "critical_high": 16}},
  "findings": {"fixed": [], "still_open": ["…"], "new": []},
  "paths": {"blocked": [], "still_open": ["…"], "new": []},
  "summary": {"fixed": 0, "still_open": 45, "new": 0, "paths_blocked": 0, "paths_still_open": 4, "paths_new": 0}
}
```

- `still_open[i].severity_changed` cho biết residual thay đổi so với baseline.
- `current_id` không tồn tại/không thuộc dự án → `404 SNAPSHOT_NOT_FOUND`; khi truyền `current_id`, `current` là metadata snapshot (`id`, `label`, `kind`, `created_at`, `summary`); không truyền thì `current` là trạng thái live.
- Retest Diff Excel gồm đúng 5 sheet: `Tổng quan Retest`, `Đã khắc phục`, `Còn tồn tại`, `Phát sinh mới`, `Đường tấn công đã chặn`; có style mức độ/CF, không chứa UUID thô.
- Xuất file trả `Content-Disposition: attachment; filename="evat-<code>-…"`.
- Excel 5 sheet gồm: `Tổng quan`, `Bảng 3 lớp`, `Đường tấn công & Choke Point`, `STRIDE`, `TCVN 11930 (Sơ bộ)`; sheet `Bảng 3 lớp` có thêm cột 19 `finding_ref_id` ẩn (width 24) để nhập lại; conditional formatting chỉ áp trên `G2:G{max_row}` (Mức gốc) và `M2:M{max_row}` (Mức tồn dư), không tô cột H (CVSS); CRITICAL `#8B0000`; 2 DataValidation trạng thái/kiểm soát trên `J`/`L`; `HOST_AUDIT` → `Kiểm tra cấu hình host`; cấp TCVN `Cấp 1..Cấp 5`; có disclaimer TCVN; không chứa UUID thô hoặc chuỗi `% tuân thủ TCVN 11930`.

## 9. Quản trị & Kho tri thức (chỉ `PLATFORM_ADMIN`)

| Method | Path | Mô tả |
| --- | --- | --- |
| `GET` | `/admin/users` | Danh sách người dùng |
| `POST` | `/admin/users` | Tạo người dùng (`username`, `password`, `role`, `display_name?`, `email?`) |
| `PATCH` | `/admin/users/{user_id}` | Sửa vai trò, trạng thái, mật khẩu, hồ sơ |
| `GET` | `/admin/settings` | Flags hiện tại + phiên bản |
| `PUT` | `/admin/settings` | Bật/tắt `enable_ai_advisory`, `enable_cloud_iac` (cloud/IaC luôn bị khóa `false`) |
| `GET` | `/admin/audit-logs?action=&limit=` | Audit log toàn hệ thống (limit 1–500, mặc định 200) |
| `GET` | `/admin/knowledge` | Trạng thái kho tri thức nội bộ (CVE→CWE) theo tenant |
| `POST` | `/admin/knowledge/cve-cwe` | Upload JSON override CVE→CWE (`multipart/form-data`, trường `file`) |
| `DELETE` | `/admin/knowledge/cve-cwe` | Khôi phục kho tri thức mặc định (xóa override của tenant) |

**Upload kho tri thức CVE→CWE**

```json
{
  "CVE-2021-44228": ["502", "400"],
  "CVE-2023-34362": ["89", "502"]
}
```

- Chỉ nhận tệp `.json` UTF-8, 1 byte–2 MB, tối đa 5000 bản ghi CVE; mỗi giá trị là danh sách CWE không rỗng (tối đa 20), mã CVE dạng `CVE-YYYY-NNNN+`, CWE dạng số hoặc `CWE-<số>`.
- Lưu theo tenant trong `knowledge_overrides` (RLS FORCE), áp dụng cho các lần phân tích tiếp theo; ghi audit `knowledge.override_updated` / `knowledge.override_deleted`.
- Lỗi: `422 INVALID_KNOWLEDGE_FILE`, `422 INVALID_KNOWLEDGE_JSON`, `422 INVALID_KNOWLEDGE_SCHEMA`.

Mọi API `/admin/*` với vai trò khác trả `403 ADMIN_REQUIRED`. `PLATFORM_ADMIN` không gọi được API dự án (`403 PLATFORM_ADMIN_NO_PROJECT_ACCESS`).

## 9b. Cài đặt AI (`/settings/ai`)

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/settings/ai` | Đã đăng nhập | Đọc cấu hình AI hiện tại (API key chỉ trả `api_key_configured: true/false`), prompt mặc định, danh sách provider, cờ `enable_ai_advisory`/`ai_endpoint_configured` và `can_edit` |
| `PUT` | `/settings/ai` | `VA_LEAD`, `PLATFORM_ADMIN` | Cập nhật Provider AI/Prompt AI/toggle AI Advisory; `VA_ENGINEER`/`DEV_INFRA` nhận `403 FORBIDDEN` |

**Cập nhật cấu hình AI**

```json
PUT /api/v1/settings/ai
{
  "provider": "openai_compatible",
  "endpoint": "http://llm-gateway.internal:8080/v1/chat/completions",
  "model": "evat-advisory",
  "api_key": "…",
  "timeout_seconds": 20,
  "temperature": 0.1,
  "max_tokens": 400,
  "system_prompt": "Thành phần: {component} ({kind})…",
  "enable_ai_advisory": true
}
```

- `provider`: `internal | openai_compatible | azure_openai | ollama | zdr_gateway`; `endpoint` rỗng hoặc URL `http(s)://` tối đa 500 ký tự, không nhúng user/password; `model` tối đa 120 ký tự; `api_key` tối đa 500 ký tự (không bao giờ trả lại nguyên văn), `clear_api_key: true` để xóa, `reset_prompt: true` để khôi phục prompt mặc định; `timeout_seconds` 1–120; `temperature` 0–2; `max_tokens` 50–4000; `system_prompt` 1–4000 ký tự; bật `enable_ai_advisory: true` bắt buộc đã có endpoint (`422 AI_ENDPOINT_REQUIRED`).
- Response bọc trong `{"ai": {...}}`: `provider`, `endpoint`, `model`, `api_key_configured`, `timeout_seconds`, `temperature`, `max_tokens`, `system_prompt`, `default_system_prompt`, `enable_ai_advisory`, `ai_endpoint_configured`, `can_edit`, `providers`, `updated_at`, `updated_by`.
- Lưu trong bảng `app_settings` khóa `ai_config` (không migration); `enable_ai_advisory` vẫn ghi qua `feature_flags`; audit `settings.ai_updated` chỉ ghi danh sách trường thay đổi + provider/model/cờ, không ghi API key.
- Lỗi validate: `422 INVALID_AI_PROVIDER`, `INVALID_AI_ENDPOINT`, `INVALID_AI_MODEL`, `INVALID_AI_API_KEY`, `INVALID_AI_TIMEOUT`, `INVALID_AI_TEMPERATURE`, `INVALID_AI_MAX_TOKENS`, `INVALID_AI_PROMPT`, `AI_ENDPOINT_REQUIRED`.
- Cấu hình này được `POST /projects/{project_id}/stride/advisory` dùng trực tiếp; mặc định AI Advisory tắt và output luôn `UNVERIFIED`.

## 10. Bảng mã lỗi chính

| HTTP | Mã | Ngữ cảnh |
| --- | --- | --- |
| 400 | `INVALID_PATH` | Đường dẫn lưu bằng chứng không hợp lệ |
| 401 | `UNAUTHENTICATED`, `INVALID_TOKEN`, `INVALID_CREDENTIALS` | Thiếu/sai token hoặc sai đăng nhập |
| 403 | `FORBIDDEN`, `PLATFORM_ADMIN_NO_PROJECT_ACCESS`, `READ_ONLY_ROLE`, `ADMIN_REQUIRED`, `AUDIT_FORBIDDEN`, `AI_ADVISORY_DISABLED` | Sai vai trò / cờ tắt |
| 404 | `NOT_FOUND`, `PROJECT_NOT_FOUND`, `FINDING_NOT_FOUND`, `VERIFICATION_NOT_FOUND`, `SNAPSHOT_NOT_FOUND`, `CLUSTER_NOT_FOUND`, `NODE_NOT_FOUND`, `EDGE_NOT_FOUND`, `STRIDE_TARGET_NOT_FOUND`, `EVIDENCE_NOT_FOUND`, `EVIDENCE_FILE_MISSING` | Không tìm thấy tài nguyên |
| 409 | `PROJECT_FINALIZED`, `PROJECT_CODE_EXISTS` | Xung đột trạng thái/mã dự án |
| 413 | `EVIDENCE_TOO_LARGE`, `BUNDLE_TOO_LARGE`, `EXCEL_TOO_LARGE` | Tệp bằng chứng vượt quá 10 MB / bundle vượt giới hạn upload / Excel xác minh vượt quá 15 MB |
| 422 | `VALIDATION_ERROR`, `VERIFICATION_INVALID`, `INVALID_SNAPSHOT_LABEL`, `INVALID_STRIDE_CATEGORY`, `INVALID_ACTION`, `AI_NOT_CONFIGURED`, `FILE_TOO_LARGE`, `ZIP_BOMB`, `ZIP_PATH_TRAVERSAL`, các mã lỗi parser; `INVALID_FILENAME`, `UNSUPPORTED_EVIDENCE_TYPE`, `EMPTY_FILE`, `MIME_MISMATCH`, `INVALID_MAGIC_BYTES`, `EVIDENCE_TARGET_REQUIRED`, `INVALID_STRIDE_ASSESSMENT`; `INVALID_OVERRIDE_FIELDS`, `INVALID_TRUST_BOUNDARY`, `INVALID_ZONE`, `NO_OVERRIDE_FIELDS`, `INVALID_MERGE`; `BULK_FILTER_REQUIRED`, `BULK_NO_FINDINGS`, `FINDINGS_NOT_FOUND`, `INVALID_BULK_FILTER`; `WHAT_IF_NO_ACTIONS`, `INVALID_WHAT_IF_ACTION`, `WHAT_IF_TARGET_NOT_FOUND`; `INVALID_KNOWLEDGE_FILE`, `INVALID_KNOWLEDGE_JSON`, `INVALID_KNOWLEDGE_SCHEMA`; `BUNDLE_INVALID`, `BUNDLE_INTEGRITY_ERROR`, `BUNDLE_ZIP_BOMB`, `EXCEL_IMPORT_INVALID`; `INVALID_AI_PROVIDER`, `INVALID_AI_ENDPOINT`, `INVALID_AI_MODEL`, `INVALID_AI_API_KEY`, `INVALID_AI_TIMEOUT`, `INVALID_AI_TEMPERATURE`, `INVALID_AI_MAX_TOKENS`, `INVALID_AI_PROMPT`, `AI_ENDPOINT_REQUIRED` | Dữ liệu đầu vào không hợp lệ (không trả 500) |
| 500 | `EVIDENCE_STORAGE_ERROR` | Lỗi ghi tệp bằng chứng trên máy chủ |
| 502 | `AI_GATEWAY_ERROR` | Endpoint AI nội bộ lỗi khi đã bật Advisory |

## 11. Ghi chú tích hợp

- Tất cả thời gian API trả ISO-8601 UTC; giao diện hiển thị `dd/mm/yyyy hh:mm:ss UTC+7`.
- Upload dùng `multipart/form-data`; kích thước tối đa mặc định 50 MB cho dữ liệu nạp/bundle (`EVAT_MAX_UPLOAD_BYTES`), 10 MB cho bằng chứng (`EVAT_MAX_EVIDENCE_BYTES`, hard cap) và 15 MB cho Excel xác minh (`verifications/import-excel`).
- API dự án trả `Cache-Control: no-store`; token JWT hợp lệ theo `EVAT_ACCESS_TOKEN_TTL_MINUTES`.
- Không có endpoint nào gọi tài nguyên ngoài; AI Advisory chỉ gọi endpoint nội bộ do người dùng cấu hình qua `PUT /settings/ai` (hoặc fallback `EVAT_AI_ENDPOINT`).
- Không có endpoint lưu What-If hay Attack Tree; không có endpoint xuất Word `.docx`.
