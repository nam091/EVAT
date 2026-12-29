# EVAT — Kiến trúc hệ thống

Tài liệu này mô tả kiến trúc kỹ thuật của **EVAT v2.0.0** — nền tảng VA-First dựa trên bằng chứng, xây dựng mới từ đặc tả SAC v2 (không kế thừa mã nguồn cũ, chỉ tham khảo có chọn lọc các module parser/helper hình học).

## 1. Mục tiêu & bất biến

1. **VA-First, bằng chứng trước**: mọi kết luận về giảm nhẹ rủi ro phải gắn bằng chứng thủ công (`evidence_note`); hệ thống không bao giờ tự kết luận "an toàn".
2. **Zero-AI Core**: toàn bộ phân tích (phơi nhiễm, STRIDE, đường tấn công, rủi ro tồn dư, clustering) chạy bằng luật tất định, không phụ thuộc LLM.
3. **100% air-gapped**: không CDN, không external worker, không `eval`; mọi thư viện/font được bundle trong build.
4. **Multi-tenant + FORCE RLS** trên 100% bảng dữ liệu dự án; RBAC đúng 4 vai trò.
5. **Không hardcode dữ liệu mẫu** trong mã ứng dụng; dữ liệu mẫu chỉ nằm ở `samples/` và test fixtures.
6. **Tất định & kiểm chứng được**: kết quả phân tích ổn định qua các lần nạp lại; blind rename pass khóa bằng SHA-256.

## 2. Sơ đồ thành phần

```mermaid
flowchart TB
  subgraph Browser
    SPA["React SPA<br/>Hash router · Zustand · SVG Canvas<br/>elkjs + Inter bundled"]
  end
  subgraph Server["FastAPI (uvicorn)"]
    MW["Security headers / CSP<br/>CORS / Error handlers"]
    AUTH["auth + deps<br/>JWT · RBAC · RLS context"]
    subgraph Routes
      R1["projects · ingest"]
      R2["graph · subdiagram · node · provenance"]
      R3["verifications · findings"]
      R4["stride · advisory"]
      R5["overview · kpi · snapshots · retest-diff · export"]
      R6["admin · users · settings · audit-logs"]
      R7["health"]
    end
    subgraph Services
      S1["ingest_service / graph_store"]
      S2["analysis_service"]
      S3["verification_service"]
      S4["stride_service"]
      S5["snapshot_service / kpi_service / export_service"]
      S6["project_service / admin_service / audit_service / settings_service"]
    end
    subgraph Engines
      E1["entity_resolution"]
      E2["sanitizer"]
      E3["stride mapper"]
      E4["clustering"]
      E5["acl (ordered first-match + LPM)"]
      E6["attack_simulator"]
      E7["verification (residual matrix)"]
    end
    subgraph Ingestors
      I1["nessus"]; I2["k8s"]; I3["network"]; I4["ad"]; I5["architecture"]
    end
  end
  subgraph Data["PostgreSQL 16"]
    PG[("JSONB tables<br/>FORCE RLS<br/>append-only trigger")]
  end
  SPA -->|"HTTP /api/v1 + JWT"| MW --> AUTH --> Routes --> Services
  Services --> Engines
  Services --> Ingestors
  Services --> PG
```

- Backend vào từ `backend/app/main.py`: middleware security headers (CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, Cache-Control cho `/api`), CORS, exception handlers thống nhất `{"detail": {"code", "message", "details?"}}`, router prefix `/api/v1`.
- Khi `EVAT_SERVE_FRONTEND=true`, backend mount `/assets` và phục vụ SPA fallback cho mọi đường dẫn không phải `/api`.
- Trong Docker, Nginx phục vụ SPA và proxy `/api/` tới `backend:8000`; CSP và security headers được áp ở cả Nginx và backend.

## 3. Mô hình dữ liệu & RLS

Migration: `backend/alembic/versions/0001_initial_evat_core.py` (Alembic, chạy bằng `EVAT_MIGRATION_DATABASE_URL` với role owner).

| Nhóm | Bảng | Vai trò |
| --- | --- | --- |
| Nền tảng | `tenants`, `users`, `app_settings` | Tenant, tài khoản RBAC, feature flags toàn cục |
| Dự án (9 bảng FORCE RLS) | `projects` | Đợt đánh giá: mã, trạng thái `DRAFT/ACTIVE/TEST/FINALIZED`, crown jewel roles |
| | `ingest_batches` | Lịch sử nạp: nguồn, chế độ, thống kê, cảnh báo |
| | `graph_nodes`, `graph_edges` | Đồ thị hợp nhất: node/edge canonical key, attributes JSONB, provenance/status |
| | `findings` | Phát hiện chuẩn hóa: `finding_ref_id`, severity, STRIDE labels, structured flags, evidence JSONB, `is_active` |
| | `finding_verifications` | Bằng chứng xác minh: status, control, original/residual severity, exposure, lateral warning, verified_by |
| | `stride_assessments` | Ghi chú thủ công STRIDE theo `(target_type, target_key, category)` |
| | `assessment_snapshots` | Baseline/retest snapshot với payload JSONB (findings, paths, summary) |
| | `audit_logs` | Nhật ký kiểm toán theo tenant/dự án |

### RLS

- Mọi bảng dự án bật `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` và `FORCE ROW LEVEL SECURITY`.
- Policy lọc theo `current_setting('app.tenant_id', true)`; với bảng có `project_id`, lọc thêm theo quyền dự án; `projects` lọc theo tenant + `created_by`/thành viên.
- Mỗi request xác thực gọi `apply_rls_context(session, tenant_id, user_id)` để đặt GUC cục bộ transaction (`set_config(..., true)`).
- Role runtime `evat_app` được tạo với `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT`; migration/seed dùng `evat_owner`. Nhờ vậy ngay cả khi tầng ứng dụng quên `WHERE tenant_id`, PostgreSQL vẫn cưỡng chế cô lập.
- Healthcheck `/api/v1/health` truy vấn `pg_class.relrowsecurity`/`relforcerowsecurity` và báo `9/9 bảng dự án`.

### Append-only & xóa sạch dự án

- Trigger `evat_append_only_guard` chặn `UPDATE/DELETE` trên dữ liệu dự án khi `projects.status = 'FINALIZED'`.
- Dự án `DRAFT/TEST` được phép xóa; `project_service.delete_project` xóa theo thứ tự phụ thuộc và trả `remaining_rows` = 0 cho cả 9 bảng. Xóa `FINALIZED` trả `409 PROJECT_FINALIZED`.
- Chuyển trạng thái hợp lệ: `DRAFT → ACTIVE → TEST → DRAFT`, `* → FINALIZED` (chỉ từ `ACTIVE`/`TEST`, có xác nhận ở UI); `FINALIZED` không thể sửa/xóa.

## 4. Luồng nạp dữ liệu (Menu 1)

`POST /api/v1/projects/{id}/ingest/{nessus|k8s|network|ad|architecture}` (multipart `file`, riêng K8s có `source_mode`).

1. **Đọc & kiểm tra an toàn** (`ingest_service.read_upload_bytes`): giới hạn kích thước upload (50 MB), kiểm tra zip (tỉ lệ nén, số entry, path traversal, tổng dung lượng giải nén), từ chối file rỗng; mọi lỗi trả `422` với mã lỗi rõ ràng (không HTTP 500).
2. **Parser theo nguồn**:
   - `nessus.py`: `lxml`/`defusedxml` đọc `.nessus`, chuẩn hóa host (IP/FQDN/hostname), finding theo plugin/CVE/CVSS/CWE, bỏ qua mức INFO (đếm `info_skipped`), gán STRIDE 3 tầng.
   - `k8s.py`: nhận live snapshot (`kubectl get ... -o json/yaml`) hoặc static manifest; tự nhận diện `LIVE_SNAPSHOT`/`STATIC_MANIFEST`; chặn Helm thô (`{{ ... }}`, `Chart.yaml`); dựng node Ingress/Service/Deployment/Pod/Namespace/ServiceAccount/RBAC; tạo finding posture; sanitizer che secret.
   - `network.py`: YAML/JSON cấu hình zone/thiết bị/rule; parser Cisco/FortiGate/Palo Alto (IR/text); tính luồng thực tế bằng ACL first-match + LPM; phát hiện rule shadowed; zone/thiết bị/firewall/route thành node/edge.
   - `ad.py`: BloodHound JSON (users, groups, computers, domains, OUs, GPOs, ACLs); finding AD hygiene (Kerberoast, AS-REP, DCSync, privileged group, local admin, cleartext secret, disabled privileged); gắn structured flags.
   - `architecture.py`: `architecture.yaml` bổ sung node/edge còn thiếu.
3. **Entity Resolution** (`engines/entity_resolution.py`): gom thực thể theo đa khóa `(IP/CIDR, FQDN, hostname, SID, namespace/service)`; ưu tiên khóa mạnh; trả canonical key ổn định; node mới có thể gộp vào node đã có từ nguồn khác.
4. **Ghi đồ thị hợp nhất** (`services/graph_store.py`): upsert node/edge/finding theo canonical key; `finding_ref_id` sinh ổn định từ `(source_domain, asset_key, vuln_id, port/protocol)`; lưu `first_seen/last_seen`, `is_active`; nạp lại cùng nguồn cập nhật thay vì nhân bản, vô hiệu hóa finding biến mất trong phạm vi nguồn (phục vụ retest).
5. **Sanitizer** (`engines/sanitizer.py`): che `[REDACTED]` trước khi ghi DB cho `Secret.data/stringData`, password, token, API key, bearer, connection string; đếm `redactions` trong batch stats.
6. **Batch & audit**: ghi `ingest_batches` (source_kind, source_mode, filename, stats, warnings) + `audit_logs` action `ingest.completed`.

## 5. Phân tích & mô phỏng (Menu 2)

### 5.1. Security-Equivalence Clustering + Outlier Breakout

`engines/clustering.py`:

- Gom node theo khóa tương đương `(trust_boundary, machine_segregation, role_tech, risk_profile_hash)` theo Shostack, tạo nhãn gọn `Web Server ×4`, `Core API ×4`, `AD User ×120`…
- **Outlier Breakout**: node có `is_outlier=true` hoặc nằm trên đường tấn công (`on_attack_path`) không bị gộp chìm; outlier giữ node riêng kèm lý do (`critical_cve`, `exposed_admin_port`, `privileged`, `host_network`, `host_path`, `attack_path`…).
- Với node bị gộp, giữ `member_keys`, `member_count`, `severity` = mức cao nhất trong nhóm; `is_crown_jewel` nếu chứa role Crown Jewel (mặc định `Database`, cấu hình theo dự án).
- Subdiagram: `build_subdiagram_payload` mở chi tiết các thành phần bên trong khối gom, giữ nguyên ngữ cảnh severity/outlier.

### 5.2. ACL & LPM

`engines/acl.py`:

- Đánh giá rule theo đúng thứ tự first-match từ trên xuống; hỗ trợ `any-any`, `deny` phía trên `any-any` (không báo giả), địa chỉ/CIDR/service/port.
- **Longest Prefix Match** cho bảng định tuyến/địa chỉ; phát hiện **shadowed rules** (rule không bao giờ khớp do rule trước đã bao phủ).
- Kết quả là các luồng `OBSERVED` thực tế giữa zone/thiết bị; luồng suy luận từ K8s (ví dụ HTTP ingress) đánh dấu `INFERRED` để người dùng xác nhận/bỏ.

### 5.3. Attack Simulator xuyên miền

`engines/attack_simulator.py`:

- Đồ thị có trọng số trên node/edge; tìm đường chi phí thấp nhất từ entry point (External/WAN) tới Crown Jewel bằng Dijkstra/BFS có trọng số, dừng tại Crown Jewel.
- Trọng số phụ thuộc mức tồn dư hiệu lực của finding trên tài sản (`CRITICAL=1, HIGH=2, MEDIUM=4`, dưới MEDIUM không đủ điều kiện khai thác), cộng chi phí di chuyển theo loại luồng; finding bị loại (`FALSE_POSITIVE`, `NOT_APPLICABLE`) hoặc tồn dư dưới MEDIUM không mở đường tấn công.
- **Choke Points**: với mỗi node/khối, tính % đường tấn công bị triệt tiêu nếu loại bỏ nó (Exposure Reduction), sắp xếp giảm dần.
- **Feedback Loop**: sau mỗi lần lưu/sửa/xóa xác minh, `verification_service` chạy lại mô phỏng trước/sau (`_simulate(before)` vs `after`), trả `feedback` cho UI (cảnh báo bypass di chuyển ngang nếu đường vòng còn tồn tại, số đường bị loại) và ghi audit.

### 5.4. STRIDE 2 lớp

`engines/stride.py` + `app/knowledge/*.json` + `services/stride_service.py`:

- **Lớp 1 — Auto-baseline tất định**:
  - Mapper 3 tầng cho Nessus: (1) thẻ `<cwe>` hoặc bảng offline `cve_cwe.json` → `cwe_stride.json`; (2) fallback CVSS3 (C/I/A) + pluginFamily + từ khóa chuẩn (`RCE`/`Privilege Escalation` → E, `Auth Bypass`/`Default Creds` → S, `DoS` → D); (3) không khớp → `UNMAPPED` (không đoán bừa).
  - K8s/Network/AD dùng bảng luật `rule_stride.json`.
  - **STRIDE-per-element** trên cụm thành phần (chống nhân bản cảnh báo) và **STRIDE-per-interaction** riêng cho luồng cắt Trust Boundary hoặc phá Machine Segregation.
- **Lớp 2 — Guided prompts & ghi chú thủ công**: mỗi ô có 2–3 câu hỏi gợi ý theo loại thành phần (`guided_prompts.json`); kỹ sư lưu ghi chú + kết luận (`NEEDS_REVIEW`, `MITIGATED`, `ACCEPTED_RISK`, `NOT_APPLICABLE`); ô có ghi chú chuyển trạng thái `MANUAL`.
- **AI Advisory (tùy chọn, mặc định tắt)**: chỉ gọi `EVAT_AI_ENDPOINT` nội bộ/ZDR khi cờ `enable_ai_advisory` bật; nếu chưa cấu hình trả `422 AI_NOT_CONFIGURED`; mọi output gắn `UNVERIFIED` và chỉ là gợi ý câu hỏi/nháp, không tác động mức phơi nhiễm.
- Thống kê: tổng ô, ô tự động, ô thủ công, ô trống, độ phủ, số finding đã ánh xạ, finding `UNMAPPED`.

## 6. Xác minh bằng chứng & ma trận tồn dư (Menu 4)

`engines/verification.py`, `services/verification_service.py`, `models.FindingVerification` (CHECK constraints + FORCE RLS).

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
- `lateral_movement_warning` suy từ structured flags của finding + attributes của node (`critical_cve`, `privileged`, `host_network`, `any_any`, `dcsync`, `cleartext_secret`) — không quét text tự do; khi sửa bản ghi giữ nguyên giá trị đã lưu.
- `POST /verifications/preview` cho phép xem trước tồn dư/phơi nhiễm mà không ghi DB (dùng ở drawer).
- Xóa xác minh đưa finding về `UNVERIFIED`, chạy lại mô phỏng, ghi audit `verification.deleted`.
- Mọi thay đổi ghi audit: `verification.recorded`, `verification.deleted`, `flow.provenance_updated`.

## 7. Snapshot, Retest & Export (Menu 5)

- **Snapshot** (`services/snapshot_service.py`): lưu payload JSONB gồm findings (severity gốc, residual, verification status), danh sách đường tấn công hiện tại (hash, cost, narrative, crown jewel, crosses_domains) và summary; `kind = BASELINE | RETEST`.
- **Retest Diff**: so sánh snapshot baseline với trạng thái hiện tại theo khóa `(source_domain, finding_ref_id)` và `path.hash`:
  - `findings.fixed`: có trong baseline, không còn trong hiện tại;
  - `findings.new`: có trong hiện tại, không có trong baseline;
  - `findings.still_open`: còn cả hai (kèm `severity_changed` nếu residual thay đổi);
  - `paths.blocked / still_open / new`.
- **KPI 3 lớp**: `summary` (rủi ro gốc → trạng thái xác minh → rủi ro tồn dư, độ phủ, cảnh báo lateral, theo miền), `attack` (tổng đường, Crown Jewels, entry points, top paths, top choke points), `graph` (clusters, raw nodes/edges, layers, outliers, crown jewels), `snapshots`.
- **Export** (`services/export_service.py`):
  - JSON chuẩn hóa 3 lớp (findings + verification + residual + STRIDE + evidence);
  - Excel `.xlsx` (openpyxl) nhiều sheet: tổng quan, phát hiện, xác minh, STRIDE, đường tấn công;
  - Draw.io XML offline;
  - Ở client: SVG/PNG sắc nét từ canvas hiện tại (chế độ `Thu gọn báo cáo`), tải trực tiếp không qua dịch vụ ngoài.

## 8. Frontend

### 8.1. Cấu trúc

- Hash router nhẹ (`src/lib/router.ts`): `#/login`, `#/projects`, `#/projects/{id}/{ingest|diagram|stride|verifications|overview}`, `#/admin`; bảo vệ route theo token + role; `ProjectGate` xử lý trạng thái dự án và quyền.
- Zustand stores: `auth` (token + user + flags), `project` (dự án hiện tại), `theme` (light/dark lưu localStorage, tôn trọng `prefers-color-scheme`), `toast` (góc dưới phải, tự ẩn).
- `AppShell`: sidebar trái gồm logo EVAT, thẻ dự án hiện tại, 5 menu nghiệp vụ, mục **Quản trị** ở góc dưới, nút đổi theme và đăng xuất.
- `VerificationDrawer` dùng chung cho Menu 2 (node/flow) và Menu 4 (bảng finding): hiển thị mức gốc, preview tồn dư, cảnh báo lateral, bằng chứng thủ công, lịch sử xác minh, form trạng thái + kiểm soát + ghi chú.
- `KpiLayers` hiển thị 3 lớp KPI, top paths, choke points, snapshot/retest diff.
- UI primitives tự viết (`Button`, `Card`, `Badge`, `Modal`, `Drawer`, `Select`, `MoreMenu`, `Tabs`, `ToastHost`, `States`) — không phụ thuộc UI library ngoài; icon `lucide-react` bundle offline.
- Theme `src/styles/theme.css`: biến CSS cho Light/Dark theo Flat Slate + Blue, thang màu severity (`CRITICAL/HIGH/MEDIUM/LOW/INFO/NONE`), typography Inter bundle.

### 8.2. Canvas DFD & đảm bảo hình học

Pipeline trong `src/lib/diagram/layout.ts` + `elkGeometry.ts`:

1. **Frame packing**: nhóm node theo `trust_boundary` thành frame; xếp shelf gọn theo vùng (CORP/AD, APP/K8s, DATA, DMZ, External, Perimeter, default, kube-system…), kích thước node đo theo text thực tế (`measureAdaptiveNodeBox`, min 200/max 276, cao 68) để không tràn chữ.
2. **ELK ordering**: dùng `elkjs` bundled (`elk.bundled.js`) để tối ưu thứ tự node trong từng frame; tái sử dụng helper `elkGeometry.ts` (`fitToView`, `resolveEdgeLabelPositions`, đo text).
3. **Orthogonal grid A\* router**: định tuyến cạnh theo lưới trực giao, tránh node/frame; cổng ra/vào theo cạnh node; đoạn stem tối thiểu; cấm cạnh cắt node hoặc cắt frame không hợp lệ; gộp cạnh trùng và nhãn cạnh đặt tại vị trí tối ưu.
4. **Label placement**: nhãn cạnh và nhãn cổng (`Local Admin`, `TCP/443`, `[Inferred]`…) đặt theo thứ tự ưu tiên tránh chồng lấn node/nhãn khác; kiểm tra `labelsAboveNodes=true`.
5. **Fit to view**: zoom mặc định ≥ 70% (bộ mẫu đạt ~85%), có nút `Vừa khung`, zoom ±, pan; viewport không cắt node (`clippedNodesViewport=0`).
6. **Modes**: `DFD Chuẩn`, `Attack Path` (highlight node/cạnh trên đường tấn công, làm mờ phần còn lại), `Thu gọn báo cáo` (ẩn nhãn phụ, giãn cách gọn cho báo cáo).
7. **Tương tác**: hover làm nổi hàng xóm; click node/edge mở drawer; double-click khối gom mở subdiagram; toggle 3 lớp `Mạng`, `App/K8s`, `AD`; nút `...` gom các chức năng phụ (lint, JSON, SVG/PNG/Draw.io, reset layout).
8. **Export**: `export.ts` clone SVG hiện tại, nhúng style/biến màu, thêm nền, xuất SVG/PNG qua Blob URL (không dùng server ngoài); Draw.io lấy từ API.

### 8.3. Kiểm chứng hình học tự động

`scripts/verify_live.mjs` mở Chromium headless (Playwright), đăng nhập qua UI, thực hiện toàn bộ luồng và đo trực tiếp DOM SVG:

- `dangling=0` (mọi cạnh có đủ điểm nối), `shortStems=0` (đoạn nối tối thiểu), `edgeNode=0` (cạnh không cắt node), `clippedPaths=0`, `clippedNodes=0` (node không vượt viewport), `textOverflow=0` (chữ không tràn khỏi node), `truncated=0` (không cắt chữ tên node), `labelNode=0`, `labelLabel=0` (nhãn không chồng nhau/không đè node), `labelsAboveNodes=true`, zoom ≥ 0.70.
- Script cũng kiểm tra CSP (không dùng `page.waitForFunction` mặc định vì CSP chặn eval; thay bằng polling DOM qua `page.evaluate`), không external request, không console/page/HTTP error (trừ 1 lỗi 422 cố ý).

## 9. Bảo mật

- **Xác thực**: JWT HS256, TTL 720 phút (cấu hình), token lưu `localStorage` (`evat_token`); mật khẩu băm `scrypt` với salt ngẫu nhiên; so sánh hằng thời gian.
- **Phân quyền**: dependency `require_project_reader`, `require_project_writer`, `require_audit_reader`; `PLATFORM_ADMIN` bị chặn ở mọi API dự án (`403 PLATFORM_ADMIN_NO_PROJECT_ACCESS`), `DEV_INFRA` bị chặn ghi (`403 READ_ONLY_ROLE`); UI ẩn/khóa hành động tương ứng và có trang `403` thân thiện.
- **RLS**: cô lập theo tenant + project; role runtime hạn chế quyền; test `test_rls_tenant_isolation` xác nhận tenant khác không đọc được dữ liệu.
- **Upload**: kiểm tra kích thước, zip-bomb, path traversal, file rỗng, Helm template thô; parser dùng `defusedxml`/`lxml` cấu hình an toàn; giới hạn kích thước trường dữ liệu.
- **Sanitizer**: che secret trước khi lưu DB; không log secret; response không trả raw secret.
- **HTTP headers**: CSP `default-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`; API `Cache-Control: no-store`.
- **Audit**: đăng nhập, tạo/cập nhật/xóa dự án, đổi trạng thái, nạp dữ liệu, xác minh, xóa xác minh, xác nhận/bỏ luồng, ghi chú STRIDE, snapshot, cập nhật cấu hình/người dùng.

## 10. Triển khai & vận hành

- **Docker Compose** (`docker-compose.yml`): `postgres` (volume bền, init role `evat_app`), `backend` (build `backend/Dockerfile`, chạy Alembic rồi uvicorn bằng user `evat` UID 10001, healthcheck `/api/v1/health`), `frontend` (multi-stage Node build → Nginx 1.27 Alpine, cổng `${EVAT_HTTP_PORT:-8080}` → 80, proxy `/api` nội bộ).
- **Air-gapped**: build image ở máy có registry, `docker save`/`load`; runtime không gọi ra ngoài. Không cần Internet cho trình duyệt.
- **Cấu hình**: `.env.example` liệt kê biến; `EVAT_AUTO_MIGRATE=false` trong compose vì entrypoint đã chạy `alembic upgrade head`.
- **Local dev**: backend uvicorn cổng 8090 + Vite cổng 5173 (proxy `/api`), hoặc build SPA và bật `EVAT_SERVE_FRONTEND=true` để phục vụ cùng cổng.
- **Quan sát**: `/api/v1/health` trả trạng thái DB, số bảng FORCE RLS, cờ tính năng, phiên bản; Admin → Tính năng & Sức khỏe hiển thị trực tiếp.

## 11. Kiểm thử

| Tầng | Công cụ | Phạm vi |
| --- | --- | --- |
| Unit backend | pytest | Mapper STRIDE 3 tầng, ACL first-match/LPM/shadowing, entity resolver đa khóa, clustering/outlier, ma trận tồn dư, validation, sanitizer, parsers (Nessus/K8s/Network/AD/Architecture), xuất Excel/JSON/Draw.io |
| Integration API | pytest + TestClient + Postgres thật | Luồng nạp → graph → stride → verification → feedback → snapshot/retest → export; RBAC 4 vai trò; RLS 9/9; xóa sạch `DRAFT/TEST`; append-only `FINALIZED`; blind rename SHA-256 |
| Frontend | tsc, vitest | Typecheck, helper format, layout hình học |
| E2E live | Playwright | 59 checks qua UI thật: 4 tài khoản, nạp mẫu, hình học sơ đồ, drawer xác minh, retest diff, STRIDE, admin, dark theme, xóa dự án, runtime hygiene |
| Tĩnh | anti_hardcode_scan.py | 0 token dữ liệu mẫu, 0 eval/new Function, 0 URL/tài nguyên ngoài trong source + dist |

## 12. Quyết định thiết kế & giới hạn

- **EVAT thay tên SAC**: thương hiệu, logo, tiêu đề ứng dụng và tiền tố biến môi trường `EVAT_`; logic nghiệp vụ giữ nguyên đặc tả SAC v2.
- **Giao diện**: dùng hash router để đơn giản hóa triển khai tĩnh/air-gapped, không cần cấu hình rewrite phức tạp; Nginx vẫn có SPA fallback.
- **Canvas**: kết hợp frame packing tự viết + ELK ordering + orthogonal A* router thay vì để ELK tự vẽ toàn bộ, nhằm kiểm soát chặt khoảng cách/nhãn và đạt các kiểm chứng hình học (zoom ≥ 70%, không chồng lấn) với dữ liệu mẫu dày.
- **AI Advisory**: chỉ là lớp gợi ý câu hỏi/nháp khi có endpoint nội bộ; không có kết luận tự động; output luôn `UNVERIFIED`; mặc định tắt.
- **Cloud/IaC**: ngoài phạm vi 3 lát cắt; giữ feature flag tắt sẵn và thông báo `422`/khóa trên UI.
- **Giới hạn hiện tại**: chưa có SSO/LDAP ngoài (dùng tài khoản nội bộ + JWT); K8s/Network/AD nhận bộ nhiều tệp dạng ZIP có kiểm tra zip-bomb/path traversal, còn Nessus nhận một tệp `.nessus`; AI Advisory cần endpoint tương thích chat completions nội bộ; parser Network hỗ trợ các mẫu cấu hình Cisco/FortiGate/Palo Alto phổ biến và YAML/JSON mô tả zone/rule.
