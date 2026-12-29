# Milestone 5 — Active Directory & Identity Graph (v4.3.1)

Nền tảng: v4.3.0 (giữ nguyên backend/Draw.io/offline/RBAC/RLS và toàn bộ test cũ). Nhịp vá v4.3.1 hoàn thiện độ chính xác của AD escalation engine, adaptive clustering/node box cho Identity Graph, nhãn topology và bộ kiểm chứng Phase 6.

## 1. Backend

- **Model & migration `0008_ad_identity_graph`**
  - `ad_principals`: `object_id`, `kind` (`USER`, `GROUP`, `COMPUTER`, `GPO`, `OU`, `DOMAIN`), `name`, `domain`, `enabled`, `is_tier0`, `properties` JSONB, `linked_asset_id` composite FK `ON DELETE SET NULL (linked_asset_id)`.
  - `ad_relations`: `source_object_id`, `target_object_id`, `edge_type`, `is_acl`, `properties` JSONB; unique `(project_id, source_object_id, target_object_id, edge_type)`.
  - Indexes theo project/kind/tier0/edge_type; touch triggers; `ENABLE` + `FORCE ROW LEVEL SECURITY`; policy SELECT cho `VA_LEAD`/`VA_ENGINEER`/`DEV_INFRA`, INSERT/UPDATE/DELETE cho `VA_LEAD`/`VA_ENGINEER`; grants cho `sac_app_user`.
  - Tổng số bảng dữ liệu dự án có RLS: **16** (thêm `ad_principals`, `ad_relations`).
- **BloodHound ingestor** (`backend/app/ingestors/ad_bloodhound.py`)
  - Hỗ trợ BloodHound v4/CE JSON và ZIP (nhiều file JSON trong ZIP), streaming/giới hạn kích thước, chống zip-bomb/path traversal/entry mã hóa/JSON rỗng/schema sai → `AdIngestError` (HTTP 422).
  - Chuẩn hóa cờ: `has_spn`, `dontreqpreauth`, `unconstrained_delegation`, `constrained_delegation`, `rbcd`, `pwd_never_expires`, `admin_count`, `laps_enabled`, `os_version`, `is_service_account`, `is_dc`, `high_value`, `is_tier0`, `compromised`, `lateral`.
  - Trích quan hệ từ `Aces`, `PrimaryGroupSID`, `Members`, `Sessions`, `LocalAdmins`, `RemoteDesktopUsers`, `PSRemoteUsers`, `DcomUsers`, `AllowedToDelegate`, `AllowedToAct`, `Links`, `ChildObjects`, `Trusts`; alias ACE `WriteSPN → GenericWrite`, `ExtendedRight → AllExtendedRights`, `DCSync → GetChanges + GetChangesAll`; map edge không phân biệt hoa thường.
  - **v4.3.1**: `HasSession` chuẩn hóa đúng chiều `COMPUTER → USER`; `EDGE_DIRECTION_SCHEMA` khai báo chiều cho toàn bộ edge type; BFS dừng ngay khi chạm Tier-0.
- **AD simulator** (`backend/app/engines/ad_simulator.py`)
  - Deterministic; tự chọn entry point là USER enabled không Tier-0 (fallback COMPUTER); BFS đường ngắn nhất tới toàn bộ Tier-0; choke points; tie-break theo thuộc tính cấu trúc (không phụ thuộc tên/SID) để bất biến khi blind rename.
  - Hygiene findings: `AD-DCSYNC`, `AD-KERBEROAST`, `AD-ASREP_ROASTING`, `AD-UNCONSTRAINED_DELEGATION`, `AD-RBCD`, `AD-DELEGATION_ABUSE`, `AD-RISKY_ACL`, `AD-TIER0_SESSION`, `AD-ADMINTO_NO_LAPS`.
  - What-if controls: `LAPS`, `PAM_TIERING`, `MFA`, `EDR`, `PROTECTED_USERS`, `REVOKE_RISKY_ACL`, `SIEM`. Control phòng ngừa chuyển path sang `BLOCKED` tại đúng step; `SIEM` chỉ đánh dấu `detection_status=DETECTED`/`alerted=true`, path vẫn `EXPLOITED`, `blocked=0`.
  - **v4.3.1**:
    - `DCSync` chỉ ghi nhận cặp `{GetChanges, GetChangesAll}` hoặc broad right `AllExtendedRights`/`GenericAll`; không ghép cặp rời rạc.
    - `LAPS` chỉ chặn `COMPUTER → COMPUTER` qua `AdminTo` khi target có `laps_enabled=false`.
    - `PAM_TIERING` chặn dangerous ACL từ non-Tier-0 → Tier-0 và `HasSession` từ non-Tier-0 `COMPUTER` → Tier-0 `USER`.
    - `SIEM` là control detective: `DETECTED` nhưng `blocked=0`; `simulate` không ghi DB.
- **Service & API** (`backend/app/services/ad_service.py`, `backend/app/api/routes/ad.py`)
  - `POST /api/v1/projects/{pid}/ingest/ad`: multipart `files`/`files[]`/`file` hoặc JSON body trực tiếp/`files` object/list; idempotent upsert; soft bridge COMPUTER → asset theo hostname/FQDN/selectors; audit `ad.ingested`.
  - `GET /api/v1/projects/{pid}/ad/summary?include_graph=false`: mặc định không trả graph; `include_graph=true` trả nodes/edges cho UI.
  - `POST /api/v1/projects/{pid}/ad/simulate`: nhận `entry_object_ids` và `what_if_overrides` (chỉ 7 control hợp lệ); không ghi đè dữ liệu AD; audit `ad.simulated`.
  - RBAC: writer (`VA_LEAD`/`VA_ENGINEER`) được ingest; reader (`VA_LEAD`/`VA_ENGINEER`/`DEV_INFRA`) được xem summary/simulate; `PLATFORM_ADMIN` không truy cập dữ liệu dự án.
- **Kiểm thử backend**: `934 passed` (931 v4.3.0 + 3 test mới trong `test_ad_identity.py`: hướng `HasSession`, cặp `DCSync`, `LAPS`/`PAM_TIERING`/`SIEM`). `test_rls_isolation.py` kiểm tra 16/16 bảng RLS.

## 2. Frontend

- **Mode `Identity / AD`** trong `DiagramStudio` (header segmented `Vẽ sơ đồ` / `Xem trực quan` / `Mô phỏng` / `Identity / AD`), giữ nguyên Draw.io offline và các mode cũ.
- **`IdentityGraphView`** (`frontend/src/components/diagram/IdentityGraphView.tsx`)
  - Gọi `summary?include_graph=true` + `simulate`; dựng subgraph mặc định từ attack paths + choke points.
  - **Adaptive clustering v4.3.1** (`frontend/src/lib/ad/adSubgraph.ts`): khóa cluster `(anchorId, direction, edgeType, nodeKind, pathStatus)`, threshold `>5`, nhãn `+N Users · MemberType` / `+N Computers · Contains`; gom cả fan-in/fan-out; giữ `criticalNodeIds`/`criticalEdgeKeys`; context anchor là Tier-0/high-value; cluster được sắp xếp theo count tăng dần. Các cụm tiêu biểu trên dataset Phase 6: `+340 Computers · Contains`, `+28 Users · MemberOf`, `+22 Users · MemberOf`.
  - **Node box & badge v4.3.1** (`frontend/src/lib/diagram/nodeText.ts`, `frontend/src/components/diagram/ad/AdNode.tsx`): `measureAdaptiveNodeBox` + `adNodeBadges` + `adKindLabel`; title 15.5px, padding ngang/dọc 16px, chiều cao 72px, badge/meta `nowrap`, hiển thị đủ badge; estimator sát thực tế hơn (title safety +12, meta safety +8, badge padding `px-1`); `data-node-child="icon|title|meta|badge"` phục vụ assertion.
  - **Layout ELK offline** (`frontend/src/lib/ad/adElkLayout.ts`, `elkjs/lib/elk.bundled.js`): dùng `measureAdaptiveNodeBox`; `elk.direction = "DOWN"` (top-to-bottom Entry → Lateral → Tier-0), spacing layers 50; zoom mặc định đạt **78%** (trước 36%), min arrow stem 16px, label layer sau node, pill đủ rộng không cắt tên edge.
  - **AD Hygiene**: title `line-clamp-2 break-words` + tooltip `title` + `data-testid="ad-finding-title-${id}"`.
  - Click-to-pin incident-only: cạnh incident opacity 1, cạnh khác/node khác opacity 0.14; `Esc` xóa pin; zoom +/−/Fit; insights panel Top Choke Points + AD Hygiene.
  - What-if controls UI: checkbox 7 control, Reset, summary paths/exploited/blocked/detected/findings; `SIEM` hiển thị DETECTED nhưng không BLOCKED.
- **Topology label v4.3.1** (`themeTokens.ts`, `routing.ts`, `topologyRouting.ts`, `topology/elkRouting.ts`, `topology/elkLayout.ts`, `TopologyEdge.tsx`): `MIN_TOPOLOGY_LABEL_WIDTH=96`; `labelMaxWidth` tối thiểu 96px; `labelWidth` vẫn dùng `estimateLabelWidth` (desired) để tránh overlap; smart truncation giữ `auth_mode` (`JWT`/`mTLS`) với `maxChars` tối thiểu 12; `horizontalOffsets` mở rộng `[0,-22,22,-44,44,-66,66,-88,88,-110,110,-132,132,-154,154]` để label không chồng node.
- **Version v4.3.1**: `frontend/src/lib/version.ts` `APP_VERSION="v4.3.1"`; sidebar `{APP_VERSION} · Air-gapped`; LoginPage `{APP_VERSION} · Air-gapped · RBAC 4 vai trò`; `package.json` version `4.3.1`.
- **Ingest UI** (`InspectorIngestTab`): section `Nạp BloodHound AD (JSON / ZIP)` với dropzone multi-file `.json,.zip`, danh sách file, xóa từng file, nút `Chạy Ingest AD`, summary principals/relations/Tier-0; `useDiagramRegistry` gọi `POST /projects/{pid}/ingest/ad` và tăng `adIngestVersion` để refresh graph.
- **Kiểm thử frontend**: `176 passed` (37 files; cập nhật/thêm `adGraph.test.ts`, `IdentityGraphView.test.tsx`, `nodeText.test.ts`, `topologyLabelV431.test.tsx`, `AppShell.test.tsx`); typecheck + build pass (single bundled chunk, không CDN/worker/eval).

## 3. Benchmark & kiểm chứng Phase 6

- **Dataset adapter** (`benchmarks/adapters/cyber_sim_to_bloodhound.py`)
  - Chuyển `cyber_simulation` JSON log ZIP → BloodHound JSON (`users.json`, `groups.json`, `computers.json`, `gpos.json`, `ous.json`, `domains.json`) + `manifest.json`; hỗ trợ blind rename seed.
  - Sample mặc định: `two_day_sample_cyber_simulator_json_format.zip` — 653.669 rows, 96 attack rows, 137 accounts (81 human users + 56 service accounts), 346 hosts; output v4.3.1: **500 principals, 877 relations, 31 Tier-0, 90 attack paths, 69 hygiene findings**.
  - Full dataset hỗ trợ qua `--data-zip` (không copy vào workspace).
- **Anti-hardcode static scan** (`benchmarks/scripts/phase6_anti_hardcode_scan.py`): quét toàn bộ `backend/app` + `frontend/src` (**283 files**) cho tên dataset/account/host/domain/blind marker; bổ sung pattern `\bIT\b` case-sensitive; **0 violation**.
- **Phase 6 live verification** (`benchmarks/scripts/phase6_ad_verify.mjs`): **28/28 checks pass**, `all_pass=true`, 0 console/page/CSP/external/HTTP error.
  - UI upload 6 file BloodHound → 500 principal / 877 quan hệ / 31 Tier-0; mode Identity/AD ELK ready (258ms, 18 nodes, 31 edges, 3 clusters, 90 paths, zoom **78%**).
  - Geometry: dangling=0, shortStems=0, edgeNode=0, clippedPaths=0, textOverflow=0, nodeTextTruncated=0, nodeChildOverflow=0, nodeChildOutOfBounds=0, badgeWrapped=0, nodesWithoutChildren=0, labelNodeOverlap=0, labelTextOverflow=0, labelsAboveNodes=true, minTextMargin=18px, minNodeFontSize=15.5px, minTitleFontSize=15.5px.
  - Layer order: Entry/Users layer 0 → Lateral layer 1 → Tier-0/DC layer 2 (top-to-bottom).
  - Cluster collapse/expand: chọn cluster nhỏ nhất (`+22 Users`) → 18 nodes/3 clusters ↔ 39 nodes/2 clusters; geometry sạch (minTextMargin 16.6px, font 15.5px).
  - Click-to-pin incident-only + Esc clear; What-if MFA → 28 BLOCKED; Reset → 90 EXPLOITED; SIEM → 90 DETECTED, 0 BLOCKED.
  - API control flip đủ 7 control: LAPS 58 blocked, PAM_TIERING 30, MFA 28, EDR 28, PROTECTED_USERS 60, REVOKE_RISKY_ACL 4, SIEM 90 detected/0 blocked; unknown control/entry → 422; DB hash trước/sau simulate không đổi.
  - **VA + AD bridge live**: tạo asset selectors hostname/FQDN khớp computer đầu tiên (`APP-SRV-01`), upload Nessus XML tối thiểu qua `/ingest/va/upload`, ingest BloodHound; `ingest_linked_assets=2`, `summary_linked_assets=2`, graph node `linked_asset_id` khớp `asset_id`, UI insights `Linked assets 2`.
  - Blind rename seed `20261228`: 500 principals/877 relations, summary/simulation/control matrix khớp 100%, 0 leaked original name/SID; `canonicalSummary` bỏ `linked_assets`.
  - Cleanup project tạm của Phase 6: 404, 0 rows còn lại; screenshots `m5-ad-overview.png`, `m5-ad-cluster-expanded.png`, `m5-ad-cluster-collapsed.png`, `m5-ad-node-badges-zoom.png`, `m5-ad-attack-paths.png`, `m5-ad-whatif-blocked.png`, `m5-ad-pinned.png` (tất cả >10KB).
- **Hồi quy**: `phase5_elk_topology_verify.mjs` **46 checks pass** (đã bỏ check trùng `anilallewar_labels_above_nodes`); `verify_3_live.mjs` **74/74**; `verify_4_live.mjs` **36/36** (check version `sidebar_version_v431` = `v4.3.1 · Air-gapped`); `verify_ingest_jobs_live.mjs` **27/27**.
- **Báo cáo & gói bằng chứng**: `benchmarks/reports/phase6_ad_verify.json`, `phase6_anti_hardcode_scan.json`, `phase5_elk_topology_verify.json`, `cyber_sim_bloodhound/manifest.json`, `cyber_sim_bloodhound_blind/manifest.json`, `benchmarks/screenshots/m5-ad-*.png`, `benchmarks/reports/sac_m5_v431_verification.zip`.

## 4. Ghi chú vận hành

- Live stack đã rebuild backend/frontend v4.3.1; backend healthy, frontend 200; migration `0008_ad_identity_graph (head)`; RLS `ENABLE` + `FORCE` trên **16/16** bảng đã kiểm tra trực tiếp trên PostgreSQL.
- Không thêm thư viện ngoài `elkjs` (đã bundle offline); không CDN/worker external/eval; giữ Flat Slate + Blue Light/Dark, Draw.io offline, RBAC 4 vai trò và toàn bộ test cũ.
- Không hardcode tên domain/username/hostname/tên group/dataset/check ID trong `backend/app/` và `frontend/src/`; adapter benchmark được phép dùng dữ liệu dataset.
- Dọn project tạm: đã xóa **100 project tạm** không có snapshot/diagram. Còn **69 project tạm** (`M3 Live ...`, `YAML Live ...`) chứa `assessment_snapshots`/`diagrams` append-only nên trigger `sac_append_only_guard` chặn DELETE; không vô hiệu trigger theo ràng buộc. 18 project non-temp cũ từ các milestone trước được giữ nguyên.
