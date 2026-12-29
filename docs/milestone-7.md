# Milestone 7 — Network LAN/WAN Modeling & Audit (v4.5.0 → v4.5.1)

Nền tảng: v4.4.0 (giữ nguyên backend/Draw.io/offline/RBAC/RLS và toàn bộ test cũ). v4.5.0 gồm **Phần A — vá nhanh Cloud Posture v4.4.1** và **Phần B — Milestone 7 Network LAN/WAN Modeling & Audit**: nạp cấu hình Cisco IOS/NX-OS/ASA, FortiGate, Network YAML/JSON, Firewall Rule CSV hoặc ZIP; dựng đồ thị LAN/WAN; audit 8 rule; mô phỏng đường tấn công từ WAN/entry tới crown jewel; What-if 7 control; giao diện Network / LAN-WAN offline bằng ELK; benchmark Phase 8 trên dataset mạng công khai + fixture.

## v4.5.1 — UI Geometry Adaptive Fit-to-View + chống đè nhãn cạnh

- **Helper dùng chung** `frontend/src/lib/diagram/elkGeometry.ts`:
  - `computeGraphBounds(nodes, edges, options)` tính bounding box thực gồm node + stroke/shadow (`nodeMargin=8`), điểm cạnh (`edgeMargin=8`) và nhãn cạnh (`labelMargin=4`).
  - `fitToView(viewportWidth, viewportHeight, bounds, options)` dùng `padding >= 24px`, `minAutoZoom = 0.25`, `maxAutoZoom = 1`, `fitZoom = min((viewportWidth - 2*padding)/graphWidth, (viewportHeight - 2*padding)/graphHeight, maxAutoZoom)`, trả `scale`, `panX`, `panY` căn giữa bounding box trong viewport thực tế; `fitGraphToView` tiện dụng cho test/view.
  - `resolveEdgeLabelPositions(edges, nodes, options)` sinh ứng viên dọc các đoạn polyline dài/ngang với `t` phân bố đều, ước lượng pill theo font/padding, kiểm tra AABB với `gap >= 6px` cho cả node và nhãn đã đặt, ưu tiên cạnh attack path/ngắn, dịch vuông góc thích ứng và mở rộng tìm kiếm khi còn xung đột; trả placement theo đúng thứ tự input.
- **Áp dụng cả 3 view ELK**:
  - `NetworkGraphView`, `CloudGraphView`, `IdentityGraphView` dùng `fitToView` + `ResizeObserver` trên container DOM; reset fit khi đổi project, expand/collapse cluster và nút Fit; `zoomBy` hạ sàn `0.25`; pan được căn giữa theo bounding box thay vì `0,0`.
  - `networkElkLayout.ts`, `cloudElkLayout.ts`, `adElkLayout.ts` dùng chung `resolveEdgeLabelPositions`, bỏ 3 bản `place*Labels` trùng lặp; chuẩn hóa bounds (shift nếu âm, mở rộng `width/height` theo nhãn) để SVG không cắt nhãn.
- **Unit test**: `frontend/src/lib/diagram/elkGeometry.test.ts` (3 test) kiểm chứng `fitToView` với đồ thị rộng `2211x656` và lớn hơn luôn nằm gọn trong viewport với padding `>= 20px`, căn giữa đúng tâm, clamp `padding >= 24`/`minAutoZoom=0.25`; `resolveEdgeLabelPositions` với 6 cạnh song song + 3 cạnh hội tụ cho `0` cặp nhãn đè nhau và `0` nhãn đè node.
- **Playwright**:
  - `phase8_network_verify.mjs` thêm 2 check bắt buộc `ui_clipped_nodes_viewport` (`clippedNodesViewport === 0`) và `ui_label_label_overlap` (`labelLabelOverlap === 0`) cho cả `ui.default` và `ui.clusterExpanded`; ghi chi tiết node lỗi/cặp nhãn lỗi vào JSON report; nâng lên **29/29 checks**.
  - `phase7_cloud_verify.mjs` thêm cùng 2 check cho Cloud default + cluster-expanded; nâng lên **27/27 checks**.
  - Chờ `networkidle` sau login/reload để tránh request nền của project cũ bị abort khi điều hướng.
- **Docs/Version**: `README.md` sửa 2 chỗ ghi nhầm `18 bảng` → `20 bảng` (`PLATFORM_ADMIN` và `ENABLE + FORCE ROW LEVEL SECURITY`), bổ sung mục v4.5.1; `frontend/src/lib/version.ts` + `frontend/package.json` + `AppShell.test.tsx` + `scripts/verify_4_live.mjs` dùng `v4.5.1 · Air-gapped`.
- **Kiểm chứng v4.5.1**: Backend **948 passed**; Frontend **195 passed / 44 files**, typecheck + build pass; Phase 8 **29/29**, Phase 7 **27/27**, Phase 6 **28/28**, Phase 5 **46 checks**, `verify_3_live` **74/74**, `verify_4_live` **36/36**, `verify_ingest_jobs_live` **27/27**; anti-hardcode **0 violation / 315 files**; 5 ảnh `m7-net-*.png` mới; gói `benchmarks/reports/sac_m7_v451_verification.zip`.
- **Dọn project tạm**: đã xóa 3 project sạch mới sinh (`Engineer Live`, `M4 Live`, `Ingest Jobs Demo`); 2 project còn `diagrams`/`assessment_snapshots` (`YAML Live`, `M3 Live`) bị trigger `sac_append_only_guard` chặn DELETE — không vô hiệu trigger theo ràng buộc.

## 1. Phần A — Cloud Posture fixes (v4.4.1)

- **`backend/app/ingestors/cloud_terraform.py`**
  - `COMPANION_RULES`: `aws_s3_bucket_acl` merge key `bucket_acl`; `azurerm_mssql_server_security_alert_policy` parent types tuple gồm `azurerm_mssql_server`, `azurerm_sql_server`; thêm `aws_elasticsearch_domain_policy` → `aws_elasticsearch_domain` (ref `domain_name`, merge `access_policies`).
  - `PUBLIC_ACCESS_BLOCK_KEYS`, `_public_access_block_fully_blocks`, `_acl_value_is_public`, `_has_public_acl`, `_parse_policy_value`, `_iter_policy_statements`, `_principal_is_wildcard`, `_policy_allows_public_principal`, `_has_public_bucket_policy`: phát hiện public bucket qua ACL/bucket policy nhưng tôn trọng `PublicAccessBlock` đầy đủ (cả 4 cờ `block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets`).
  - `_is_public_resource` dùng thêm bucket policy và guard PAB; `_find_parent_address`/`_merge_companions` hỗ trợ parent types tuple.
- **`backend/app/engines/cloud_simulator.py`**
  - `_supports_access_logging` (chỉ bucket/storage account/load balancer/VPC/VNet), `_is_policy_or_alert_resource`; `_has_logging` thêm `flow_logs`/`flow_log`; `CLOUD-NO-ENCRYPTION` loại trừ policy/alert; `CLOUD-NO-LOGGING` chỉ áp dụng resource hỗ trợ access/flow logging.
- **`backend/app/services/cloud_service.py`**
  - Loại synthetic `INTERNET` khỏi `resources.created/updated/unchanged/total`, `by_provider`, `by_category`, `public`, `crown_jewels`; vẫn giữ row `INTERNET` trong DB cho graph/attack paths.
- **Kiểm thử & metrics Terragoat mới**
  - `backend/tests/test_cloud_iac.py`: cập nhật metrics và thêm 2 test Part A (S3 ACL/policy/PAB; logging/encryption scope + companion merge); 8 passed.
  - Metrics: resources total 101, created 101, relations total/created 119 (2 relation bị direction validation loại), merged_companions 22, secret_fields 26, public 12, crown_jewels 46, by_provider AWS 53/AZURE 38/GCP 10, by_category DATABASE 26/STORAGE 14, posture total 82, by_rule IAM-PRIVESC 2, IAM-WILDCARD 3, IMDSV1 2, INLINE-SECRET 17, NO-ENCRYPTION 38, NO-LOGGING 13, OPEN-SG-ADMIN 2, PUBLIC-DB 4, PUBLIC-STORAGE 1; attack paths 7, entry 1, crown targets 46, shortest 1, choke 10; controls blocked 6/1/1/1/4/1, SIEM 0/7; DB counts 102 resources (incl INTERNET), 119 relations.
  - `benchmarks/scripts/phase7_cloud_verify.mjs`: EXPECTED cập nhật theo metrics trên, milestone string `v4.5.0 — Cloud Posture fixes (Phase 7 regression)`, thêm check `resources.created === EXPECTED.resources_total`; `benchmarks/integrity/terragoat_sha256.json` cập nhật SHA phase7 script; `phase7_sha_verify.py` `all_ok=true`.

## 2. Phần B — Backend Network LAN/WAN

- **Model & migration `0010_network_lan_wan_graph`**
  - `net_nodes`: `node_key`, `vendor`, `node_type`, `zone_tier`, `name`, `cidr`, `vlan_id`, `is_entry`, `is_crown_jewel`, `properties` JSONB, `linked_asset_id` composite FK `ON DELETE SET NULL (linked_asset_id)`.
  - `net_links`: `source_key`, `target_key`, `edge_type`, `properties` JSONB; unique `(project_id, source_key, target_key, edge_type)`.
  - Enum/check cho `vendor` (`CISCO`, `FORTINET`, `PALOALTO`, `JUNIPER`, `GENERIC`), `node_type` 12 loại, `zone_tier` 6 loại, `edge_type` 7 loại; indexes theo project/vendor/type/zone/entry/crown/edge_type; touch triggers; `ENABLE` + `FORCE ROW LEVEL SECURITY`; policy SELECT cho `VA_LEAD`/`VA_ENGINEER`/`DEV_INFRA`, INSERT/UPDATE/DELETE cho `VA_LEAD`/`VA_ENGINEER`; grants `sac_app_user`.
  - Tổng số bảng dữ liệu dự án có RLS: **20** (thêm `net_nodes`, `net_links`).
- **Ingestor `backend/app/ingestors/network_config.py`**
  - Parse Cisco IOS/NX-OS/ASA (hostname, interface, VLAN, trunk, ACL, object-group, route-map, crypto/VPN, logging/netflow, legacy mgmt, secret), FortiGate (`config system interface/zone`, firewall address/addrgrp/service/vip/vipgrp/policy, VPN, logging/netflow), Network YAML/JSON (`nodes`/`links`/`rules`), Firewall Rule CSV và ZIP nhiều file.
  - Chống zip-bomb/path traversal/entry mã hóa/file rỗng/sai định dạng → `NetworkIngestError` (HTTP 422); giới hạn upload 50MB, uncompressed 100MB, file 20MB, 500 entry, 50k nodes, 100k links.
  - Sanitizer redact secret (`enable secret`, `snmp-server community`, `pre-shared-key`, `ENC ...`, `password`, `snmp_community`, ...), không lưu secret thô; `_secret_fields`/`_has_inline_secret`.
  - Soft bridge dữ liệu hostname/management IP/FQDN/selectors để gán `linked_asset_id` với asset hiện có.
  - Cờ UI bổ sung trong `properties`: `_vendor`, `_zone_tier`, `_node_type`, `_vlan_id`, `_is_entry`, `_is_crown_jewel`, `_has_inline_secret`, `_secret_fields`, `legacy_mgmt`, `management_protocols`, `logging`, `netflow`, `any_source`, `any_destination`, `any_port`, `flat`, `weak_vpn`, `mfa`, `ike_version`, `crypto_suite`.
- **Engine `backend/app/engines/network_simulator.py`**
  - Deterministic; entry point tự động từ `WAN_INTERNET` hoặc `is_entry`; BFS đường ngắn nhất tới toàn bộ crown jewel và dừng tại crown jewel; choke points; tie-break theo thuộc tính cấu trúc (không phụ thuộc tên/key) để bất biến khi blind rename.
  - 8 audit rule: `NET-ANY-ANY-RULE`, `NET-EXPOSED-MGMT-PORT`, `NET-FLAT-INTER-VLAN`, `NET-NO-RULE-LOGGING`, `NET-LEGACY-MGMT-PROTO`, `NET-WEAK-VPN-CRYPTO`, `NET-NO-OOB-MGMT`, `NET-CLEARTEXT-SECRET`.
  - 7 What-if control: `BLOCK_ANY_ANY_RULES`, `RESTRICT_WAN_MGMT_PORTS`, `ENFORCE_INTER_VLAN_SEGMENTATION`, `ISOLATE_MGMT_OOB_VLAN`, `DISABLE_LEGACY_MGMT_PROTO`, `ENFORCE_VPN_IKEV2_MFA`, `NETFLOW_SIEM`. 6 control phòng ngừa chuyển path sang `BLOCKED` tại đúng step; `NETFLOW_SIEM` chỉ đánh dấu `detection_status=DETECTED`/`alerted=true`, path vẫn `EXPLOITED`, `blocked=0`.
  - `NET_EDGE_DIRECTION_SCHEMA` khai báo chiều cho toàn bộ edge type; `normalize_network_links` lọc link sai chiều/thiếu node/trùng lặp.
- **Service & API** (`backend/app/services/network_service.py`, `backend/app/schemas/network.py`, `backend/app/api/routes/network.py`)
  - `POST /api/v1/projects/{pid}/ingest/network`: multipart `files`/`files[]`/`file` hoặc JSON body trực tiếp; idempotent upsert; soft bridge `linked_asset_id`; audit `network.ingested`.
  - `GET /api/v1/projects/{pid}/network/summary?include_graph=false`: mặc định không trả graph; `include_graph=true` trả nodes/links cho UI.
  - `POST /api/v1/projects/{pid}/network/simulate`: nhận `entry_keys`/`entry_nodes` và `what_if_overrides` (chỉ 7 control hợp lệ); unknown control/entry → 422; không ghi đè dữ liệu network; audit `network.simulated`.
  - RBAC: writer (`VA_LEAD`/`VA_ENGINEER`) được ingest; reader (`VA_LEAD`/`VA_ENGINEER`/`DEV_INFRA`) được xem summary/simulate; `PLATFORM_ADMIN` không truy cập dữ liệu dự án.
- **Kiểm thử backend**: `948 passed` (940 v4.4.0 + 8 test mới trong `test_network_lan_wan.py`: formats/ZIP/idempotent/bridge/summary/audit, fuzz 422, RBAC/cross-tenant, control flip no DB mutation, blind rename structural equivalence, parser/engine units + RLS 20/20). `test_rls_isolation.py` kiểm tra 20/20 bảng RLS.

## 3. Phần B — Frontend Network / LAN-WAN

- **Mode `Network / LAN-WAN`** trong `DiagramStudio` (header segmented `Vẽ sơ đồ` / `Xem trực quan` / `Mô phỏng` / `Identity / AD` / `Cloud / IaC` / `Network / LAN-WAN`), giữ nguyên Draw.io offline và 5 mode cũ; header giữ nhóm action bên phải không bị wrap đè sidebar ở viewport 1440px.
- **`NetworkGraphView`** (`frontend/src/components/diagram/NetworkGraphView.tsx`)
  - Gọi `summary?include_graph=true` + `simulate`; dựng subgraph từ attack paths + choke points; critical nodes/edges giữ nguyên, anchor là critical node hoặc node có degree >= 6.
  - **Adaptive clustering** (`frontend/src/lib/network/networkGraph.ts`): khóa cluster `(anchorId, direction, edgeType, nodeType, pathStatus)`, threshold `>5`, nhãn `+6 Access Switches · TRUNK_LINK`; gom cả fan-in/fan-out; cluster sort count tăng dần.
  - **Node box & badge** (`frontend/src/lib/diagram/nodeText.ts`, `frontend/src/components/diagram/network/NetworkNode.tsx`): `measureAdaptiveNodeBox` hỗ trợ options padding; network dùng padding 18px, title 15.5px, badge/meta `nowrap`, badge Vendor/Zone/VLAN/Public-WAN/Crown/Telnet-Legacy/Any-Any/Weak VPN; `data-node-child="icon|title|meta|badge"` phục vụ assertion.
  - **Layout ELK offline** (`frontend/src/lib/network/networkElkLayout.ts`, `elkjs/lib/elk.bundled.js`): `elk.direction = "RIGHT"` (Entry → Intermediate → Server/MGMT), spacing layers 36, min arrow stem 16px, label layer sau node, pill đủ rộng không cắt tên edge; zoom mặc định đạt **65%**.
  - **Network Audit Findings**: title `line-clamp-2 break-words` + tooltip `title` + `data-testid="network-finding-title-${id}"`.
  - Click-to-pin incident-only: cạnh incident opacity 1, cạnh khác/node khác opacity 0.14; `Esc` xóa pin; zoom +/−/Fit; insights panel Nodes & Zones/Entry points/Crown Jewels/Linked assets, Links & Rules, Top Choke Points, Network Audit Findings.
  - What-if controls UI: checkbox 7 control, Reset, summary paths/exploited/blocked/detected/findings; `NETFLOW_SIEM` hiển thị DETECTED nhưng không BLOCKED.
- **Version v4.5.0**: `frontend/src/lib/version.ts` `APP_VERSION="v4.5.0"`; sidebar `{APP_VERSION} · Air-gapped`; `package.json` version `4.5.0`.
- **Ingest UI** (`InspectorIngestTab`): section `Nạp cấu hình LAN/WAN (Cisco / FortiGate / YAML / CSV / ZIP)` với dropzone multi-file `.cfg/.conf/.txt/.yaml/.yml/.json/.csv/.zip`, danh sách file, xóa từng file, nút `Chạy Ingest Network`, summary nodes/links/crown jewels/linked assets/secret fields/skipped links; `useDiagramRegistry` gọi `POST /projects/{pid}/ingest/network` và tăng `networkIngestVersion` để refresh graph.
- **Kiểm thử frontend**: `192 passed` (43 files; thêm `networkGraph.test.ts`, `NetworkGraphView.test.tsx`, `InspectorNetworkIngest.test.tsx`; cập nhật `AppShell.test.tsx` version v4.5.0); typecheck + build pass (single bundled chunk, không CDN/worker/eval).

## 4. Benchmark & kiểm chứng Phase 8

- **Dataset** (`benchmarks/datasets/network_lan_wan`, 16 file):
  - `cisco_batfish/*.cfg`: 13 Cisco IOS config công khai từ `batfish/batfish` (`networks/example/live/configs`).
  - `fortigate/realistic-sanitized.conf`: 1 FortiGate config công khai từ `taygos818/fortigate-copilot` (`sample-configs/realistic-sanitized.conf`, synthetic RFC 5737/1918).
  - `network_yaml/enterprise_lan_wan.yaml`: topology LAN/WAN authored (WAN, DMZ, user/server VLAN, OOB MGMT, VPN, 6 access switch fan-out, 6 crown jewels).
  - `firewall_csv/enterprise_firewall_rules.csv`: firewall rule export authored (allow/deny, logging/netflow, mgmt ports).
  - Dataset SHA-256 `a4027633fe4ede3c3e9449194d352fa1ff77be7ca6ab7b536ed93608d85e5500`.
- **Adapter** (`benchmarks/adapters/network_to_bundle.py`)
  - Đóng gói `enterprise_bundle.zip` (YAML + CSV + FortiGate) và `cisco_batfish.zip` (13 Cisco) + `manifest.json` (dataset/adapter/bundle/entry SHA-256, file map).
  - `--blind-rename-seed 20261229`: rename hostname/node/IP/CIDR/VLAN/rule/file theo thứ tự ổn định, giữ nguyên cấu trúc; 0 leaked hostname/IP/VLAN/rule.
  - Output normal: `benchmarks/reports/network_lan_wan/{enterprise_bundle.zip,cisco_batfish.zip,manifest.json}`; blind: `benchmarks/reports/network_lan_wan_blind/...`.
- **SHA-256 lock**: `benchmarks/integrity/network_sha256.json` khóa dataset/adapter/bundles/manifests/Phase 8 scripts; `benchmarks/scripts/phase8_sha_verify.py` kiểm tra `all_ok=true` (report `benchmarks/reports/phase8_sha_verify.json`).
- **Anti-hardcode static scan** (`benchmarks/scripts/phase8_anti_hardcode_scan.py`): quét toàn bộ `backend/app` + `frontend/src` (**313 files**) cho tên dataset/hostname/IP/CIDR/VLAN/rule/file/blind marker; **0 violation**.
- **Phase 8 live verification** (`benchmarks/scripts/phase8_network_verify.mjs`): **27/27 checks pass**, `all_pass=true`, 0 console/page/CSP/external/HTTP error.
  - UI upload 3 file YAML+CSV+FortiGate → 36 nodes / 50 links / 40 audit findings / 8 attack paths / 6 crown jewels / 8 entry points / 1 secret field / 1 asset liên kết; formats CSV 1, FORTINET 1, YAML 1; by_vendor CISCO 20/FORTINET 16; by_type ACCESS_SWITCH 6, CORE_SWITCH 1, DMZ_ZONE 2, FIREWALL 3, MGMT_ZONE 1, SERVER_ZONE 5, SUBNET 9, USER_ZONE 1, VLAN_SEGMENT 3, VPN_GATEWAY 2, WAN_INTERNET 3; by_zone_tier BRANCH_WAN 1, DMZ 7, MGMT_OOB 4, SERVER_LAN 4, USER_LAN 14, WAN 6.
  - Audit by rule: `NET-ANY-ANY-RULE` 3, `NET-CLEARTEXT-SECRET` 1, `NET-EXPOSED-MGMT-PORT` 11, `NET-FLAT-INTER-VLAN` 4, `NET-LEGACY-MGMT-PROTO` 6, `NET-NO-OOB-MGMT` 2, `NET-NO-RULE-LOGGING` 12, `NET-WEAK-VPN-CRYPTO` 1.
  - Mode Network/LAN-WAN ELK ready (159ms, 18 nodes, 20 edges, 1 cluster, 8 paths, zoom **65%**).
  - Geometry: dangling=0, shortStems=0, edgeNode=0, clippedPaths=0, clippedPathsCanvas=0, textOverflow=0, nodeTextTruncated=0, nodeChildOverflow=0, nodeChildOutOfBounds=0, badgeWrapped=0, nodesWithoutChildren=0, labelNodeOverlap=0, labelTextOverflow=0, labelsAboveNodes=true, minTextMargin=19.1px, minNodeFontSize=15.5px, minTitleFontSize=15.5px.
  - Cluster collapse/expand: `+6 Access Switches · TRUNK_LINK` → 18 nodes/1 cluster ↔ 23 nodes/0 cluster; geometry sạch; collapse khôi phục 18/1.
  - Click-to-pin incident-only + Esc clear; What-if UI đủ 7 control; API control flip: `BLOCK_ANY_ANY_RULES` 1 blocked, `RESTRICT_WAN_MGMT_PORTS` 6, `ENFORCE_INTER_VLAN_SEGMENTATION` 2, `ISOLATE_MGMT_OOB_VLAN` 1, `DISABLE_LEGACY_MGMT_PROTO` 3, `ENFORCE_VPN_IKEV2_MFA` 2, `NETFLOW_SIEM` 8 detected/0 blocked; unknown control/entry → 422; DB hash trước/sau simulate không đổi.
  - **VA + Network bridge live**: tạo asset selectors hostname `edge-fw` trước ingest; `ingest_linked_assets=1`, summary `linked_assets=1`, UI insights `Linked assets 1`.
  - Blind rename seed `20261229`: 36 nodes/50 links, summary/simulation/control matrix khớp 100%, 0 leaked hostname/IP/rule/VLAN; DB hash không đổi.
  - Cisco Batfish parser: 13 config → 61 nodes / 176 links / 128 findings / 205 paths / 6 crown jewels / 41 entry points / 34 secret fields; blind parser structural equivalence (summary/simulation/control matrix) 100%, 0 leaked hostname/IP.
  - Cleanup 4 project tạm của Phase 8: 404, 0 rows còn lại; screenshots `m7-net-overview.png`, `m7-net-node-badges-zoom.png`, `m7-net-whatif-blocked.png`, `m7-net-pinned.png`, `m7-net-cluster-expanded.png` (tất cả >10KB).
- **Hồi quy**: Backend **948 passed**; Frontend **192 passed / 43 files**; `phase7_cloud_verify.mjs` **25/25**; `phase6_ad_verify.mjs` **28/28**; `phase5_elk_topology_verify.mjs` **46 checks**; `verify_3_live.mjs` **74/74**; `verify_4_live.mjs` **36/36** (check version `sidebar_version_v450` = `v4.5.0 · Air-gapped`); `verify_ingest_jobs_live.mjs` **27/27**.
- **Báo cáo & gói bằng chứng**: `benchmarks/reports/phase8_network_verify.json`, `phase8_anti_hardcode_scan.json`, `phase8_sha_verify.json`, `network_lan_wan/manifest.json`, `network_lan_wan_blind/manifest.json`, `benchmarks/screenshots/m7-net-*.png`, `benchmarks/reports/sac_m7_network_verification.zip`.

## 5. Ghi chú vận hành

- Live stack đã rebuild backend/frontend v4.5.1; backend healthy, frontend 200; migration `0010_network_lan_wan_graph (head)`; RLS `ENABLE` + `FORCE` trên **20/20** bảng đã kiểm tra trực tiếp trên PostgreSQL.
- Không thêm thư viện ngoài `elkjs` (đã bundle offline); không CDN/worker external/eval; giữ Flat Slate + Blue Light/Dark, Draw.io offline, RBAC 4 vai trò và toàn bộ test cũ.
- Không hardcode tên dataset/hostname/IP/CIDR/VLAN/rule/check ID trong `backend/app/` và `frontend/src/`; adapter benchmark được phép dùng dữ liệu dataset.
- Dọn project tạm: Phase 8 tạo 4 project tạm (UI, blind, Cisco parser, Cisco blind) và đã xóa sạch (404, 0 rows `net_nodes`/`net_links`/`projects`). Còn **71** project tạm cũ từ `verify_3_live.mjs`/`verify_4_live.mjs` chứa `assessment_snapshots`/`diagrams` append-only nên trigger `sac_append_only_guard` chặn DELETE; không vô hiệu trigger theo ràng buộc.
