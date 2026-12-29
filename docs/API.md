# EVAT — Tài liệu API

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

## 1. Health & Auth

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/health` | Công khai | Trạng thái DB, RLS 9 bảng, phiên bản, feature flags |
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

**Health mẫu**

```json
{
  "status": "ok",
  "db": true,
  "version": "2.0.0",
  "app_name": "EVAT — Evidence-based Vulnerability Assessment & Threat modeling",
  "rls_enabled_tables": 9,
  "rls_expected_tables": 9,
  "rls_forced_all": true,
  "flags": {"enable_cloud_iac": false, "enable_ai_advisory": false},
  "error": null
}
```

## 2. Dự án & Nạp dữ liệu

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects` | Đọc dự án | Liệt kê dự án (kèm counts) |
| `POST` | `/projects` | Ghi dự án | Tạo dự án (`name`, `code?`, `description?`, `status?`, `crown_jewel_roles?`) |
| `GET` | `/projects/{project_id}` | Đọc dự án | Chi tiết dự án |
| `PATCH` | `/projects/{project_id}` | Ghi dự án | Sửa tên/mô tả/crown jewel roles (chặn nếu `FINALIZED`) |
| `POST` | `/projects/{project_id}/status` | Ghi dự án | Đổi trạng thái `DRAFT/ACTIVE/TEST/FINALIZED` |
| `DELETE` | `/projects/{project_id}` | Ghi dự án | Xóa sạch dự án `DRAFT/TEST`; `FINALIZED` → `409 PROJECT_FINALIZED` |
| `GET` | `/projects/{project_id}/audit-logs` | Đọc audit dự án | Audit log của dự án (chỉ `VA_LEAD`/`VA_ENGINEER`; `DEV_INFRA` nhận `403 AUDIT_FORBIDDEN`; admin dùng `/admin/audit-logs`) |
| `GET` | `/projects/{project_id}/ingest/batches` | Đọc dự án | Lịch sử các batch nạp |
| `POST` | `/projects/{project_id}/ingest/nessus` | Ghi dự án | Upload `.nessus` (`multipart/form-data`, trường `file`) |
| `POST` | `/projects/{project_id}/ingest/k8s` | Ghi dự án | Upload K8s snapshot/manifest (`file`, `source_mode=auto\|LIVE_SNAPSHOT\|STATIC_MANIFEST`) |
| `POST` | `/projects/{project_id}/ingest/network` | Ghi dự án | Upload cấu hình mạng YAML/JSON/ZIP (`file`) |
| `POST` | `/projects/{project_id}/ingest/ad` | Ghi dự án | Upload BloodHound JSON/ZIP (`file`) |
| `POST` | `/projects/{project_id}/ingest/architecture` | Ghi dự án | Upload `architecture.yaml` (`file`) |

**Tạo dự án**

```http
POST /api/v1/projects
Authorization: Bearer <token>

{"name": "Demo EVAT", "code": "EVAT-DEMO", "description": "Mô tả", "crown_jewel_roles": ["Database"]}
```

**Kết quả nạp mẫu (rút gọn)**

```json
{
  "batch_id": "<uuid>",
  "source_kind": "K8S",
  "source_mode": "LIVE_SNAPSHOT",
  "filename": "live_snapshot.json",
  "stats": {
    "nodes_created": 8,
    "edges_created": 5,
    "findings_created": 20,
    "redactions": 11,
    "info_skipped": 0
  },
  "warnings": [],
  "created_at": "2026-12-29T11:32:00+00:00"
}
```

**Mã lỗi thường gặp**: `PROJECT_CODE_EXISTS` (409), `PROJECT_FINALIZED` (409), `FILE_TOO_LARGE` (422), `ZIP_BOMB` (422), `ZIP_PATH_TRAVERSAL` (422), `VALIDATION_ERROR` (422), `NOT_FOUND` (404), `PLATFORM_ADMIN_NO_PROJECT_ACCESS` (403), `READ_ONLY_ROLE` (403).

## 3. Đồ thị, sơ đồ & luồng dữ liệu

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects/{project_id}/graph` | Đọc dự án | Payload sơ đồ gọn: `nodes` (khối/outlier), `edges`, `boundaries`, `layers`, `attack_paths`, `lint`, `stats`. Query: `layers=NETWORK,APP_K8S,AD`, `view=standard\|report` |
| `GET` | `/projects/{project_id}/graph/clusters/{cluster_id}` | Đọc dự án | Subdiagram chi tiết các thành phần trong khối gom |
| `GET` | `/projects/{project_id}/graph/node?key=<node_key>` | Đọc dự án | Chi tiết node (finding, luồng, ngữ cảnh) |
| `POST` | `/projects/{project_id}/flows/provenance` | Ghi dự án | Xác nhận/bỏ/mở lại luồng suy luận |

**Xác nhận luồng `[Inferred]`**

```json
POST /api/v1/projects/{project_id}/flows/provenance
{"edge_ids": ["<edge_uuid>"], "action": "CONFIRM", "note": "Đã đối chiếu cấu hình ingress"}
```

`action`: `CONFIRM` (chuyển `OBSERVED` + `CONFIRMED`), `DISMISS` (status `DISMISSED`), `REOPEN` (status `ACTIVE`). Ghi audit `flow.provenance_updated`; dự án `FINALIZED` trả `409 PROJECT_FINALIZED`.

## 4. Xác minh bằng chứng & rủi ro tồn dư

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects/{project_id}/findings` | Đọc dự án | Danh sách finding + verification + residual. Query: `domain`, `status`, `severity`, `search`, `include_inactive` |
| `GET` | `/projects/{project_id}/verifications` | Đọc dự án | Tương tự `/findings` (dùng cho màn Xác minh) |
| `GET` | `/projects/{project_id}/verifications/summary` | Đọc dự án | Tổng hợp trạng thái, residual counts, độ phủ, điểm rủi ro |
| `POST` | `/projects/{project_id}/verifications` | Ghi dự án | Tạo/cập nhật xác minh cho finding |
| `PATCH` | `/projects/{project_id}/verifications/{verification_id}` | Ghi dự án | Sửa xác minh (giữ cờ lateral đã lưu; `original_severity` luôn lấy từ DB) |
| `DELETE` | `/projects/{project_id}/verifications/{verification_id}` | Ghi dự án | Xóa xác minh, finding về `UNVERIFIED` |
| `POST` | `/projects/{project_id}/verifications/preview` | Đọc dự án | Xem trước `residual_severity`/`effective_exposure` không ghi DB |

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
  "feedback": {"paths_before": 13, "paths_after": 13, "eliminated_count": 0, "bypass_warning": true, "message": "Chưa triệt tiêu đường tấn công nào, còn 13 đường tấn công sống sót tới Crown Jewel."}
}
```

Quy tắc validation (`422 VERIFICATION_INVALID`):

- `status` ∈ `UNVERIFIED | CONFIRMED | MITIGATED_BY_CONTROL | FALSE_POSITIVE | NOT_APPLICABLE`.
- `evidence_note` bắt buộc ≥ 3 ký tự.
- `MITIGATED_BY_CONTROL` bắt buộc `compensating_control_type` ∈ `SEGMENTATION | K8S_NETWORK_POLICY | PERIMETER_FIREWALL | WAF | MTLS_AUTH | INTERNAL_ONLY | OTHER`.
- Ma trận hạ bậc xem [ARCHITECTURE.md §6](ARCHITECTURE.md#6-xác-minh-bằng-chứng--ma-trận-tồn-dư-menu-4).

**Preview tồn dư**

```json
POST /api/v1/projects/{project_id}/verifications/preview
{"original_severity": "MEDIUM", "status": "MITIGATED_BY_CONTROL", "compensating_control_type": "SEGMENTATION", "lateral_movement_warning": false}
```

## 5. STRIDE & AI Advisory

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects/{project_id}/stride` | Đọc dự án | Ma trận STRIDE: `rows` (node cluster + flow), `cells` (`auto`, `manual_note`, `manual_result`, `guided_prompts`, `status`), `summary`, `unmapped_findings` |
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
- `POST /stride/advisory`: khi cờ tắt → `403 AI_ADVISORY_DISABLED`; thiếu endpoint → `422 AI_NOT_CONFIGURED`; kết quả luôn gắn `UNVERIFIED`.

## 6. Tổng quan, Snapshot, Retest & Xuất dữ liệu

| Method | Path | Quyền | Mô tả |
| --- | --- | --- | --- |
| `GET` | `/projects/{project_id}/kpi` | Đọc dự án | KPI 3 lớp: `summary`, `attack`, `graph`, `snapshots`, `project` |
| `GET` | `/projects/{project_id}/snapshots` | Đọc dự án | Danh sách snapshot |
| `POST` | `/projects/{project_id}/snapshots` | Ghi dự án | Tạo snapshot (`label`, `kind=BASELINE\|RETEST`) |
| `GET` | `/projects/{project_id}/retest-diff?baseline_id=<id>` | Đọc dự án | Diff baseline với trạng thái hiện tại |
| `GET` | `/projects/{project_id}/export/findings.json` | Đọc dự án | Tải JSON chuẩn hóa 3 lớp |
| `GET` | `/projects/{project_id}/export/findings.xlsx` | Đọc dự án | Tải Excel `.xlsx` nhiều sheet |
| `GET` | `/projects/{project_id}/export/diagram.drawio` | Đọc dự án | Tải Draw.io XML |

**Tạo snapshot**

```json
POST /api/v1/projects/{project_id}/snapshots
{"label": "Baseline trước đánh giá", "kind": "BASELINE"}
```

**Retest diff (rút gọn)**

```json
{
  "baseline": {"id": "<uuid>", "label": "Baseline trước đánh giá", "kind": "BASELINE", "summary": {"findings": 43, "paths": 13, "critical_high": 17}},
  "current": {"summary": {"findings": 43, "paths": 10, "critical_high": 15}},
  "findings": {"fixed": [], "still_open": ["…"], "new": []},
  "paths": {"blocked": ["…"], "still_open": ["…"], "new": []},
  "summary": {"fixed": 0, "still_open": 43, "new": 0, "paths_blocked": 3, "paths_still_open": 10, "paths_new": 0}
}
```

- `still_open[i].severity_changed` cho biết residual thay đổi so với baseline.
- Xuất file trả `Content-Disposition: attachment; filename="evat-<code>-…"`.

## 7. Quản trị (chỉ `PLATFORM_ADMIN`)

| Method | Path | Mô tả |
| --- | --- | --- |
| `GET` | `/admin/users` | Danh sách người dùng |
| `POST` | `/admin/users` | Tạo người dùng (`username`, `password`, `role`, `display_name?`, `email?`) |
| `PATCH` | `/admin/users/{user_id}` | Sửa vai trò, trạng thái, mật khẩu, hồ sơ |
| `GET` | `/admin/settings` | Flags hiện tại + phiên bản |
| `PUT` | `/admin/settings` | Bật/tắt `enable_ai_advisory`, `enable_cloud_iac` (cloud/IaC luôn bị khóa `false`) |
| `GET` | `/admin/audit-logs?action=&limit=` | Audit log toàn hệ thống (limit 1–500, mặc định 200) |

Mọi API `/admin/*` với vai trò khác trả `403 ADMIN_REQUIRED`. `PLATFORM_ADMIN` không gọi được API dự án (`403 PLATFORM_ADMIN_NO_PROJECT_ACCESS`).

## 8. Bảng mã lỗi chính

| HTTP | Mã | Ngữ cảnh |
| --- | --- | --- |
| 401 | `UNAUTHENTICATED`, `INVALID_TOKEN`, `INVALID_CREDENTIALS` | Thiếu/sai token hoặc sai đăng nhập |
| 403 | `FORBIDDEN`, `PLATFORM_ADMIN_NO_PROJECT_ACCESS`, `READ_ONLY_ROLE`, `ADMIN_REQUIRED`, `AUDIT_FORBIDDEN`, `AI_ADVISORY_DISABLED` | Sai vai trò / cờ tắt |
| 404 | `NOT_FOUND`, `PROJECT_NOT_FOUND`, `FINDING_NOT_FOUND`, `VERIFICATION_NOT_FOUND`, `SNAPSHOT_NOT_FOUND`, `CLUSTER_NOT_FOUND`, `NODE_NOT_FOUND`, `EDGE_NOT_FOUND`, `STRIDE_TARGET_NOT_FOUND` | Không tìm thấy tài nguyên |
| 409 | `PROJECT_FINALIZED`, `PROJECT_CODE_EXISTS` | Xung đột trạng thái/mã dự án |
| 422 | `VALIDATION_ERROR`, `VERIFICATION_INVALID`, `INVALID_SNAPSHOT_LABEL`, `INVALID_STRIDE_CATEGORY`, `INVALID_ACTION`, `AI_NOT_CONFIGURED`, `FILE_TOO_LARGE`, `ZIP_BOMB`, `ZIP_PATH_TRAVERSAL`, các mã lỗi parser | Dữ liệu đầu vào không hợp lệ (không trả 500) |
| 502 | `AI_GATEWAY_ERROR` | Endpoint AI nội bộ lỗi khi đã bật Advisory |

## 9. Ghi chú tích hợp

- Tất cả thời gian API trả ISO-8601 UTC; giao diện hiển thị `dd/mm/yyyy hh:mm:ss UTC+7`.
- Upload dùng `multipart/form-data`; kích thước tối đa mặc định 50 MB (`EVAT_MAX_UPLOAD_BYTES`).
- API dự án trả `Cache-Control: no-store`; token JWT hợp lệ theo `EVAT_ACCESS_TOKEN_TTL_MINUTES`.
- Không có endpoint nào gọi tài nguyên ngoài; AI Advisory chỉ gọi `EVAT_AI_ENDPOINT` do quản trị cấu hình.
