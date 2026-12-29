# Milestone 6 — Cloud & IaC (v4.4.0)

Nền tảng: v4.3.1 (giữ nguyên backend/Draw.io/offline/RBAC/RLS và toàn bộ test cũ). Milestone 6 bổ sung Cloud & IaC: nạp Terraform Plan/State JSON hoặc ZIP, dựng đồ thị tài nguyên cloud, phát hiện posture findings, mô phỏng đường tấn công từ Internet/public tới crown jewel, What-if 7 control, giao diện Cloud/IaC offline bằng ELK và bộ kiểm chứng Phase 7 trên dataset Terragoat.

## 1. Backend

- **Model & migration `0009_cloud_iac_graph`**
  - `cloud_resources`: `address`, `provider`, `resource_type`, `name`, `category`, `is_public`, `is_crown_jewel`, `properties` JSONB, `linked_asset_id` composite FK `ON DELETE SET NULL (linked_asset_id)`.
  - `cloud_relations`: `source_address`, `target_address`, `edge_type`, `properties` JSONB; unique `(project_id, source_address, target_address, edge_type)`.
  - Indexes theo project/provider/category/public/crown/edge_type; touch triggers; `ENABLE` + `FORCE ROW LEVEL SECURITY`; policy SELECT cho `VA_LEAD`/`VA_ENGINEER`/`DEV_INFRA`, INSERT/UPDATE/DELETE cho `VA_LEAD`/`VA_ENGINEER`; grants cho `sac_app_user`.
  - Tổng số bảng dữ liệu dự án có RLS: **18** (thêm `cloud_resources`, `cloud_relations`).
- **Terraform ingestor** (`backend/app/ingestors/cloud_terraform.py`)
  - Parse Terraform 1.2 Plan JSON (`planned_values` + `configuration`) và State JSON (`values`), hỗ trợ ZIP nhiều file JSON; chống zip-bomb/path traversal/entry mã hóa/JSON rỗng/schema sai → `CloudIngestError` (HTTP 422).
  - Companion merge 20 companion resources (ví dụ policy/attachment/security rule/encryption/logging) vào resource cha; zero-leak sanitizer 26 secret field (`[REDACTED]` trước khi ghi JSONB, không lưu secret thô); public/crown detection; relations derivation; synthetic `INTERNET` node cho public exposure.
  - Cờ UI bổ sung trong `properties`: `_open_ingress`, `_iam_wildcard`, `_imdsv1`, `_is_public`, `_is_crown_jewel`, `_provider`, `_category`, `_resource_type`, `_has_inline_secret`, `_secret_fields`.
- **Cloud simulator** (`backend/app/engines/cloud_simulator.py`)
  - Deterministic; tự chọn entry point `INTERNET` nếu có, fallback public resources; BFS đường ngắn nhất tới toàn bộ crown jewel và dừng tại crown jewel; choke points; tie-break theo thuộc tính cấu trúc (không phụ thuộc tên/address) để bất biến khi blind rename.
  - 9 posture rule: `CLOUD-IAM-PRIVESC`, `CLOUD-IAM-WILDCARD`, `CLOUD-IMDSV1`, `CLOUD-INLINE-SECRET`, `CLOUD-NO-ENCRYPTION`, `CLOUD-NO-LOGGING`, `CLOUD-OPEN-SG-ADMIN`, `CLOUD-PUBLIC-DB`, `CLOUD-PUBLIC-STORAGE`.
  - 7 What-if control: `RESTRICT_PUBLIC_INGRESS`, `BLOCK_PUBLIC_STORAGE`, `LEAST_PRIVILEGE_IAM`, `ENFORCE_IMDSV2`, `PRIVATE_SUBNET_ISOLATION`, `ENFORCE_ENCRYPTION`, `CLOUD_SIEM_GUARDDUTY`. 6 control phòng ngừa chuyển path sang `BLOCKED` tại đúng step; `CLOUD_SIEM_GUARDDUTY` chỉ đánh dấu `detection_status=DETECTED`/`alerted=true`, path vẫn `EXPLOITED`, `blocked=0`.
  - `CLOUD_EDGE_DIRECTION_SCHEMA` khai báo chiều cho toàn bộ edge type; `normalize_cloud_relations` lọc relation sai chiều/thiếu node/trùng lặp.
- **Service & API** (`backend/app/services/cloud_service.py`, `backend/app/api/routes/cloud.py`)
  - `POST /api/v1/projects/{pid}/ingest/cloud`: multipart `files`/`files[]`/`file` hoặc JSON body trực tiếp/`files` object/list; idempotent upsert; soft bridge `linked_asset_id` theo hostname/FQDN/selectors/name; audit `cloud.ingested`.
  - `GET /api/v1/projects/{pid}/cloud/summary?include_graph=false`: mặc định không trả graph; `include_graph=true` trả nodes/edges cho UI.
  - `POST /api/v1/projects/{pid}/cloud/simulate`: nhận `entry_addresses` và `what_if_overrides` (chỉ 7 control hợp lệ); không ghi đè dữ liệu cloud; audit `cloud.simulated`.
  - RBAC: writer (`VA_LEAD`/`VA_ENGINEER`) được ingest; reader (`VA_LEAD`/`VA_ENGINEER`/`DEV_INFRA`) được xem summary/simulate; `PLATFORM_ADMIN` không truy cập dữ liệu dự án.
- **Kiểm thử backend**: `940 passed` (934 v4.3.1 + 6 test mới trong `test_cloud_iac.py`: ingest Plan/State/ZIP, idempotent + bridge + summary + audit, zero-leak secret, companion merge, blind rename structural equivalence, control flip/edge direction). `test_rls_isolation.py` kiểm tra 18/18 bảng RLS.

## 2. Frontend

- **Mode `Cloud / IaC`** trong `DiagramStudio` (header segmented `Vẽ sơ đồ` / `Xem trực quan` / `Mô phỏng` / `Identity / AD` / `Cloud / IaC`), giữ nguyên Draw.io offline và 4 mode cũ.
- **`CloudGraphView`** (`frontend/src/components/diagram/CloudGraphView.tsx`)
  - Gọi `summary?include_graph=true` + `simulate`; dựng subgraph từ attack paths + choke points; critical nodes/edges giữ nguyên, anchor là critical node hoặc node có degree >= 6.
  - **Adaptive clustering** (`frontend/src/lib/cloud/cloudGraph.ts`): khóa cluster `(anchorId, direction, edgeType, category, pathStatus)`, threshold `>5`, nhãn `+N Databases · REFERENCES`; gom cả fan-in/fan-out; cluster sort count tăng dần. Trên Terragoat: `+10 Databases · REFERENCES` (anchor `azurerm_resource_group.example`).
  - **Node box & badge** (`frontend/src/lib/diagram/nodeText.ts`, `frontend/src/components/diagram/cloud/CloudNode.tsx`): `measureAdaptiveNodeBox` hỗ trợ options padding; cloud dùng padding 18px, title 15.5px, badge/meta `nowrap`, badge provider/Public/Crown/Secret/Open SG/Wildcard/IMDSv1; `data-node-child="icon|title|meta|badge"` phục vụ assertion.
  - **Layout ELK offline** (`frontend/src/lib/cloud/cloudElkLayout.ts`, `elkjs/lib/elk.bundled.js`): `elk.direction = "RIGHT"` (Entry → Intermediate → Data), spacing layers 56, min arrow stem 16px, label layer sau node, pill đủ rộng không cắt tên edge; zoom mặc định đạt **74%**.
  - **Cloud Posture Findings**: title `line-clamp-2 break-words` + tooltip `title` + `data-testid="cloud-finding-title-${id}"`.
  - Click-to-pin incident-only: cạnh incident opacity 1, cạnh khác/node khác opacity 0.14; `Esc` xóa pin; zoom +/−/Fit; insights panel Resources/Crown Jewels/Relations/Linked assets, Top Choke Points, Cloud Posture Findings.
  - What-if controls UI: checkbox 7 control, Reset, summary paths/exploited/blocked/detected/findings; `CLOUD_SIEM_GUARDDUTY` hiển thị DETECTED nhưng không BLOCKED.
- **Version v4.4.0**: `frontend/src/lib/version.ts` `APP_VERSION="v4.4.0"`; sidebar `{APP_VERSION} · Air-gapped`; `package.json` version `4.4.0`.
- **Ingest UI** (`InspectorIngestTab`): section `Nạp Terraform JSON (terraform show -json / ZIP)` với dropzone multi-file `.json,.zip`, danh sách file, xóa từng file, nút `Chạy Ingest Cloud`, summary resources/relations/public/crown jewels/linked assets/companions/secret fields/skipped relations; `useDiagramRegistry` gọi `POST /projects/{pid}/ingest/cloud` và tăng `cloudIngestVersion` để refresh graph.
- **Kiểm thử frontend**: `184 passed` (40 files; thêm `cloudGraph.test.ts`, `CloudGraphView.test.tsx`, `InspectorCloudIngest.test.tsx`; cập nhật `AppShell.test.tsx` version v4.4.0); typecheck + build pass (single bundled chunk, không CDN/worker/eval).

## 3. Benchmark & kiểm chứng Phase 7

- **Dataset adapter** (`benchmarks/adapters/terragoat_to_tfjson.py`)
  - Parse HCL subset của `bridgecrewio/terragoat` → Terraform 1.2 Plan JSON (`planned_values` + `configuration`) + State JSON (`values`) + `manifest.json`; hỗ trợ `--blind-rename-seed`.
  - Dataset: 72 files / 1.8MB, 123 resources (AWS 63 / AZURE 49 / GCP 11), dataset SHA-256 `d2042ce7a9e1458d...`; blind rename seed `20261229`, 0 leaked identifier.
  - Output normal: `benchmarks/reports/terragoat_tfjson/{terragoat_plan.json,terragoat_state.json,manifest.json}`; blind: `benchmarks/reports/terragoat_tfjson_blind/...`.
- **SHA-256 lock**: `benchmarks/integrity/terragoat_sha256.json` khóa dataset/adapter/manifests/Phase 7 scripts; `benchmarks/scripts/phase7_sha_verify.py` kiểm tra `all_ok=true` (report `benchmarks/reports/phase7_sha_verify.json`).
- **Anti-hardcode static scan** (`benchmarks/scripts/phase7_anti_hardcode_scan.py`): quét toàn bộ `backend/app` + `frontend/src` (**298 files**) cho tên dataset/account/tag/resource address/name/source file/blind marker; **0 violation**.
- **Phase 7 live verification** (`benchmarks/scripts/phase7_cloud_verify.mjs`): **25/25 checks pass**, `all_pass=true`, 0 console/page/CSP/external/HTTP error.
  - UI upload 2 file Terraform JSON → 103 tài nguyên / 122 quan hệ / 12 public / 48 crown jewels / 20 companion gộp / 26 secret field ẩn / 1 asset liên kết; 84 posture findings (`CLOUD-IAM-PRIVESC` 2, `CLOUD-IAM-WILDCARD` 3, `CLOUD-IMDSV1` 2, `CLOUD-INLINE-SECRET` 18, `CLOUD-NO-ENCRYPTION` 40, `CLOUD-NO-LOGGING` 12, `CLOUD-OPEN-SG-ADMIN` 2, `CLOUD-PUBLIC-DB` 4, `CLOUD-PUBLIC-STORAGE` 1); 7 attack paths, shortest 1, 10 choke points.
  - Mode Cloud/IaC ELK ready (156ms, 14 nodes, 16 edges, 1 cluster, 7 paths, zoom **74%**).
  - Geometry: dangling=0, shortStems=0, edgeNode=0, clippedPaths=0, clippedPathsCanvas=0, textOverflow=0, nodeTextTruncated=0, nodeChildOverflow=0, nodeChildOutOfBounds=0, badgeWrapped=0, nodesWithoutChildren=0, labelNodeOverlap=0, labelTextOverflow=0, labelsAboveNodes=true, minTextMargin=20px, minNodeFontSize=15.5px, minTitleFontSize=15.5px.
  - Cluster collapse/expand: `+10 Databases · REFERENCES` → 14 nodes/1 cluster ↔ 23 nodes/0 cluster; geometry sạch; collapse khôi phục 14/1.
  - Click-to-pin incident-only + Esc clear; What-if UI đủ 7 control; API control flip: RESTRICT_PUBLIC_INGRESS 6 blocked, BLOCK_PUBLIC_STORAGE 1, LEAST_PRIVILEGE_IAM 1, ENFORCE_IMDSV2 1, PRIVATE_SUBNET_ISOLATION 4, ENFORCE_ENCRYPTION 1, CLOUD_SIEM_GUARDDUTY 7 detected/0 blocked; unknown control/entry → 422; DB hash trước/sau simulate không đổi.
  - **VA + Cloud bridge live**: tạo asset selectors hostname `web_host` trước ingest; `ingest_linked_assets=1`, summary `linked_assets=1`, UI insights `Linked assets 1`.
  - Blind rename seed `20261229`: 103 resources/122 relations, summary/simulation/control matrix khớp 100%, 0 leaked identifier/address; DB hash không đổi.
  - Cleanup project tạm của Phase 7: 404, 0 rows còn lại; screenshots `m6-cloud-overview.png`, `m6-cloud-node-badges-zoom.png`, `m6-cloud-whatif-blocked.png`, `m6-cloud-pinned.png`, `m6-cloud-cluster-expanded.png` (tất cả >10KB).
- **Hồi quy**: Backend **940 passed**; Frontend **184 passed / 40 files**; `phase6_ad_verify.mjs` **28/28**; `phase5_elk_topology_verify.mjs` **46 checks**; `verify_3_live.mjs` **74/74**; `verify_4_live.mjs` **36/36** (check version `sidebar_version_v440` = `v4.4.0 · Air-gapped`); `verify_ingest_jobs_live.mjs` **27/27**.
- **Báo cáo & gói bằng chứng**: `benchmarks/reports/phase7_cloud_verify.json`, `phase7_anti_hardcode_scan.json`, `phase7_sha_verify.json`, `phase5_elk_topology_verify.json`, `phase6_ad_verify.json`, `terragoat_tfjson/manifest.json`, `terragoat_tfjson_blind/manifest.json`, `benchmarks/screenshots/m6-cloud-*.png`, `benchmarks/reports/sac_m6_cloud_verification.zip`.

## 4. Ghi chú vận hành

- Live stack đã rebuild backend/frontend v4.4.0; backend healthy, frontend 200; migration `0009_cloud_iac_graph (head)`; RLS `ENABLE` + `FORCE` trên **18/18** bảng đã kiểm tra trực tiếp trên PostgreSQL.
- Không thêm thư viện ngoài `elkjs` (đã bundle offline); không CDN/worker external/eval; giữ Flat Slate + Blue Light/Dark, Draw.io offline, RBAC 4 vai trò và toàn bộ test cũ.
- Không hardcode tên dataset/resource/account/tag/identifier trong `backend/app/` và `frontend/src/`; adapter benchmark được phép dùng dữ liệu dataset.
- Dọn project tạm: Phase 7 tạo 2 project tạm (UI + blind) và đã xóa sạch (404, 0 rows `cloud_resources`/`cloud_relations`/`projects`). Đã dọn thêm 2 project tạm mới (`Ingest Jobs Demo`, `M4 Live`) không có snapshot/diagram; còn **71** project tạm cũ từ `verify_3_live.mjs`/`verify_4_live.mjs` chứa `assessment_snapshots`/`diagrams` append-only nên trigger `sac_append_only_guard` chặn DELETE; không vô hiệu trigger theo ràng buộc.
