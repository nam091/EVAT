# Milestone 4 (v4.2) — People 4 bậc quyền, Evidence Grounding, Knowledge Pack offline, Auto-Risk AND/OR, Deterministic Attack Simulator, Universal Posture Suite & Word Posture/Kill Chain

> Trạng thái: **Milestone 4 hoàn tất — v4.2.3 (v4.2 + Minimalism & Focus Mode Polish + Compact Diagram Shapes, Readable Typography & Clean Table Alignment + Precision Diagram Typography/Centering & Architecture YAML Auto-Generation)** trên nền v4.1 (giữ nguyên 100% air-gapped, RBAC 4 vai trò, PostgreSQL ENABLE + FORCE RLS, Zero-leak AI, Flat Slate + Blue theme, 0 thư viện UI/CDN/font ngoài). Backend **916 passed** (843 v4.1 + 67 M4 + 6 v4.2.3), Frontend **28 files / 135 tests** (83 v4.1 + 37 M4 + 7 v4.2.1 + 5 v4.2.2 + 3 v4.2.3), Live Chromium 4 vai trò **36/36 checks**, hồi quy v4.1 **74/74 checks** (65 + 3 check Focus Mode/topbar/filter + 3 check v4.2.2 + 3 check v4.2.3), live ingest jobs **27/27 checks**, live Nessus compliance **28/28 checks** (script lịch sử), 0 console error / 0 page error / 0 CSP violation / 0 external request / 0 failed request / 0 HTTP lỗi. Bổ sung **Nessus XML ingestion**, **nạp nhiều file `.nessus`/`.csv` chạy ngầm có tiến độ/hủy sạch** (migration `0007_ingest_jobs`, **14/14 bảng RLS**), vá `PostureSuiteDrawer` (nhãn `Đã xác thực từ Ingest`, trần confidence ≤65% khi 0 flows/tỷ lệ cô lập cao), nhịp **v4.2.1 Minimalism & Focus Mode Polish** (Focus Mode toàn màn hình cho DiagramStudio, Global Topbar 1 User Popover, nén SimulationToolbar 1 dòng, tối giản header/filter/action toàn bộ tab còn lại), nhịp **v4.2.2 Compact Diagram Shapes, Readable Typography & Clean Table Alignment** (node Topology/Draw.io gọn theo chữ, bỏ `Team-*`/`• ACTIVE`/mô tả loại khỏi shape, People `actor_label` + bậc quyền, badge rủi ro/cờ nguy hiểm gọn, Draw.io auto-fit zoom 78%, bảng Findings căn giữa 1 dòng, bỏ badge owner, ẩn cột JIRA trống, nhãn trạng thái tiếng Việt), và nhịp **v4.2.3 Precision Diagram Typography/Centering & Architecture YAML Auto-Generation** (căn giữa/tỷ lệ chữ-khung TopologyView, Draw.io đóng panel phải mặc định + chữ to căn giữa + nhãn ngoài bám sát icon + cylinder đúng tâm, Import/Export/Template `architecture.yaml` backend + UI, cập nhật 25 mẫu thư viện offline).

## 1. People node — 4 bậc quyền, 3 cờ danh tính & Evidence Grounding

- **Loại tài sản mới**: `people_actor` thuộc nhóm **Con người & Tài khoản** trong catalog (tổng **21 component_type / 6 nhóm**), icon người, alias tiếng Việt; thư viện Draw.io offline bổ sung mẫu **People / Actor** (25 entries).
- **4 bậc quyền cố định** (`PRIVILEGE_TIERS`): `ANONYMOUS` → Ẩn danh, `STANDARD_USER` → Người dùng thường, `OPERATOR` → Vận hành, `PRIVILEGED_ADMIN` → Quản trị đặc quyền.
- **Nhãn tác nhân tự do** `actor_label` (ví dụ "Quản trị viên", "Nhân viên kế toán") lưu trong `assets.selectors` cùng `privilege_tier`; **ẩn khỏi bảng Bộ chọn UI** để không lộ dữ liệu kỹ thuật thô.
- **3 cờ kiểm soát danh tính** trong `exposure_flags`: `has_mfa`, `has_pam_jit`, `endpoint_edr` (boolean). Form People trong AddAssetModal và AssetDrawer cho phép nhập bậc quyền, nhãn tác nhân và 3 checkbox; chip hiển thị trên node/flow và Inspector.
- **Evidence Grounding `_flag_sources`** (`backend/app/services/evidence_service.py`):
  - `FLAG_SOURCES_KEY = "_flag_sources"` lưu trong `assets.selectors` (server-owned, không nhận từ client, không gửi lên AI projection).
  - Nguồn cờ: `VERIFIED_INGEST` (xác minh từ ingestion K8s/Nessus) và `MANUAL` (khai báo tay qua API/UI).
  - Tạo asset: gắn `MANUAL` cho các cờ boolean được khai báo; cập nhật asset: `preserve_sources_on_selector_edit` giữ nguyên nguồn cũ khi sửa selector, cờ bật mới qua UI/API được đánh dấu `MANUAL`; ingestion K8s dùng `apply_ingested_flags` gắn `VERIFIED_INGEST`.
  - UI: `assetDrawerUtils.ts` có `FLAG_SOURCES_KEY`, `FLAG_SOURCE_LABELS` (`Đã xác thực` / `Khai báo tay`), `flagSourceLabel`, `flagSourcesFromSelectors`; `AssetDrawerSections` render tag nguồn `asset-flag-source-${key}`; AssetDrawer lọc `_flag_sources` khỏi bảng selector và hiển thị tag nguồn cho 3 cờ danh tính (`asset-identity-source-${key}`).
  - Audit `asset.updated` giữ đủ `changed_fields`; AI projection chỉ gửi cờ boolean allowlist, không gửi nhãn tự do/notes/`_flag_sources`.

## 2. Knowledge Pack offline đa nguồn (50 rules)

- **5 file YAML** trong `backend/app/knowledge/`, mỗi file 10 rule (tổng **50 rule**):
  - `people_rules.yaml` — People / tài khoản / bậc quyền / MFA / PAM / EDR.
  - `network_dmz_rules.yaml` — DMZ, ingress/egress, segmentation, firewall/WAF.
  - `flow_protocol_rules.yaml` — giao thức, xác thực luồng, cross-trust-boundary.
  - `data_identity_rules.yaml` — dữ liệu trọng yếu, DB, storage, identity/SSO, KMS.
  - `app_k8s_rules.yaml` — ứng dụng, Kubernetes workload, sidecar, service account.
- **Nguồn tham chiếu**: MITRE ATT&CK, OWASP, CWE, CAPEC, CIS, TCVN, CVSS; mỗi rule có `rule_id`, `title`, `severity`, `confidence`, `mitre_tactic`, `mitre_technique`, `sources`, `required_privilege`, `granted_privilege`, `condition_tree`, `exploit_action_template` tiếng Việt.
- **Condition tree AND/OR tối đa 2 cấp**: node lá là điều kiện kiểm tra thuộc tính tài sản/luồng/cờ danh tính; hỗ trợ `AND`/`OR`, phủ định, so sánh tập giá trị; validate bằng Pydantic và `condition_eval.py`.
- **Loader/Catalog** (`loader.py`, `catalog.py`): nạp YAML offline lúc khởi động, chuẩn hóa prefix `CWE-xxx`, cache catalog, không gọi mạng.
- **Static rule linter test** (`test_knowledge_pack.py`): 50 rule ID duy nhất, `match` không rỗng, operand khớp schema thật (`zones`, `component_types`, `privilege_tiers`, `auth_modes`, `EXPOSURE_FLAG_KEYS`, flow fields, finding severities/statuses, controls, actor modes), `required_privilege <= granted_privilege`, không có rule chết; People rules phủ đủ 4 bậc quyền và 3 actor mode.

## 3. Auto-Risk + điều kiện AND/OR + AI Advisory

- **Sinh rủi ro tự động**: `POST /api/v1/projects/{pid}/risks/auto-generate` chạy `risk_generator.py` trên toàn bộ asset/flow, sinh `diagram_risks` từ 50 rule; **idempotent** theo khóa `(project_id, target_type, asset_id/flow_id, rule_id)`, giữ nguyên mục đã review (`CONFIRMED`/`MITIGATED`/`DISMISSED`) và condition tree người dùng đã sửa.
- **Confidence theo Evidence Grounding**: rủi ro chỉ mang `confidence=VERIFIED` khi cờ có `_flag_sources == "VERIFIED_INGEST"` hoặc có Finding VA thật; cờ `MANUAL` hạ xuống `INFERRED` / `NEEDS_CHECK`, không tự nâng lên VERIFIED.
- **CRUD rủi ro**: `GET/POST/PATCH/DELETE /api/v1/projects/{pid}/risks`; trạng thái review `PENDING` → `CONFIRMED` / `MITIGATED` / `DISMISSED`; nguồn `AUTO_RULE` / `AI_ADVISORY` / `MANUAL`; ràng buộc target độc quyền NODE hoặc FLOW.
- **AI enrich**: `POST /api/v1/projects/{pid}/risks/ai-enrich` chỉ chạy khi policy `CLOUD_ZDR` và role ghi dữ liệu; projection zero-leak (allowlist), guardrail, grounding, de-mask trong RAM; kết quả tạo đề xuất `AI_ADVISORY`/`PENDING` cần người duyệt, không tự động ghi đè.
- **Audit**: `risks.auto_generated`, `risk.updated`, `simulation.executed`, `scenario.saved`, `posture.checked`.
- **UI**: tab **Rủi ro & Điều kiện** trong AssetDrawer và FlowDrawer; `ConditionBuilder` AND/OR 2 cấp; duyệt nhanh **Xác nhận** / **Đã có kiểm soát chặn** / **Bỏ qua**; thêm rủi ro thủ công; nút **AI gợi ý** ẩn/disable khi policy `DISABLED` hoặc role `DEV_INFRA`; chip rủi ro gọn trên node/flow.

## 4. Deterministic Attack Simulator + Exploitation Logs + What-if

- **Engine** `attack_simulator.py`: mô phỏng tất định (không random), **Kleene 3-valued logic** cho AND/OR (`TRUE` / `FALSE` / `UNKNOWN`), leo thang đặc quyền theo `required_privilege` → `granted_privilege`, **cycle-safe** (không lặp vô hạn), hỗ trợ điểm bắt đầu bất kỳ, mục tiêu tùy chọn, actor mode `COMPROMISED` / `NEGLIGENT` / `MALICIOUS_INSIDER`.
- **Bước mô phỏng**: `ENTRY`, `NODE_EXPLOIT`, `FLOW_TRAVERSE`, `PRIVILEGE_ESCALATION`, `CONDITIONAL`; trạng thái `EXPLOITED` / `BLOCKED` / `CONDITIONAL`; log tiếng Việt có pha, node/flow, kỹ thuật MITRE, bậc quyền trước → sau, lý do; summary gồm số khai thác, số chặn, số cần xác minh, quyền cao nhất, đích trọng yếu, đã tới đích hay chưa.
- **Tối ưu & sửa lỗi engine**: `collect_steps=False` cho blast radius (log string lazy); `asset_view`/`flow_view`/`finding_view` dùng chung; entry node chỉ vào `exploited_nodes` khi thực sự `EXPLOITED`; target `ANONYMOUS` được enqueue đúng (`previous is None or rank > previous`); `target_reached` chỉ khi node đích `EXPLOITED`.
- **Lọc actor_mode & đếm khớp log**: khi chạy `COMPROMISED`, bỏ qua rule có `actor_mode` không khớp (ví dụ `PEOPLE-008`/T1566 của `NEGLIGENT`), không sinh bước `BLOCKED` giả; số đếm trên header và log khớp đúng số bước thực tế.
- **API**:
  - `POST /api/v1/projects/{pid}/simulations/run` — chạy mô phỏng; `what_if` overrides (bật MFA, PAM/JIT, EDR, NetPol ingress/egress, vá CVE) **chỉ tồn tại trong RAM**, không ghi DB, không đổi rủi ro.
  - `GET/POST/DELETE /api/v1/projects/{pid}/simulations/scenarios` — lưu/đọc/xóa kịch bản (entry, target, actor mode, tên duy nhất theo project).
  - `POST /api/v1/projects/{pid}/simulations/posture-check` — chạy Universal Posture Suite, trả 5 khối + summary, audit `posture.checked`.
- **UI mô phỏng**:
  - 3 mode trên DiagramStudioHeader: **Vẽ sơ đồ | Xem trực quan | Mô phỏng**.
  - `SimulationToolbar`: chọn điểm bắt đầu, actor mode, mục tiêu, kịch bản đã lưu, **Tự sinh rủi ro**, **Kiểm tra chuẩn**, **What-if**, **Chạy / Tạm dừng**, bước tiếp, reset, tốc độ `0.5x / 1x / 2x`.
  - `SimulationOverlay` SVG/CSS: đường chạy đỏ, khiên xanh cho `BLOCKED`, hổ phách cho `CONDITIONAL`; pill leo thang quyền `data-testid="sim-escalation-${assetKey}"`; tôn trọng `prefers-reduced-motion` (`data-reduced-motion`, bỏ pulse).
  - `ExploitationLogPanel`: log trực tiếp, click bước để highlight node/flow; summary badge **Đã tới đích** / **Đường tấn công đã bị chặn tại ...**.
  - `WhatIfDrawer`: bật/tắt MFA, PAM/JIT, EDR, NetPol ingress/egress, vá CVE; nhãn **Thử nghiệm — không thay đổi dữ liệu**; so sánh với kịch bản gốc; badge khiên xanh khi bị chặn.

## 5. Universal Automated Posture Suite (5 khối)

- **Engine** `backend/app/engines/posture_suite.py` (thuần, không DB/HTTP): `run_posture_suite(assets, flows, risks, findings, unmapped=())` chạy trên mọi sơ đồ theo selector thuộc tính, không hard-code tên node.
- **Khối 1 — Model Confidence (0–100) + Drift Warnings**:
  - Cross-TB verification: trừ tối đa **25** theo tỷ lệ luồng cắt Trust Boundary chưa xác minh đủ 5 trường.
  - Flag evidence: trừ tối đa **20** theo tỷ lệ cờ phơi nhiễm chỉ `MANUAL` (chưa `VERIFIED_INGEST`).
  - People identity: trừ tối đa **15** theo tỷ lệ tài khoản People chưa xác nhận đủ 3 cờ danh tính.
  - Isolated assets: trừ `min(10, n*2)` cho tài sản không có luồng.
  - Shadow assets: trừ `min(20, n*5)` cho mục `unmapped_va_queue` trạng thái `OPEN` có findings; sinh `drift_warnings`.
  - Trần xác minh luồng: nếu `flow_count == 0` hoặc `isolated_ratio >= 0.5` (tỷ lệ tài sản cô lập cao), các kiểm tra luồng chỉ ở mức `NEEDS_CHECK`; nếu raw score > 65 thì score bị giới hạn **65%**, thêm component `flow_verification_cap {flows, isolated, total_assets, penalty}` và reason tiếng Việt nêu rõ lý do trừ điểm.
  - Trả `score`, `reasons`, `drift_warnings`, `components` (verified/total/penalty từng thành phần).
- **Khối 2 — Toxic Combinations TC-01..TC-04**:
  - `TC-01`: không có luồng trực tiếp `EXTERNAL → DATA`.
  - `TC-02`: luồng cắt Trust Boundary phải xác thực/mã hóa (không `auth_mode=NONE`, không cleartext `http/ldap/ftp/telnet/smb`).
  - `TC-03`: tài khoản `PRIVILEGED_ADMIN` truy cập APP/DATA phải có `has_mfa` hoặc `has_pam_jit`.
  - `TC-04`: Public Ingress + CVE Critical/High đang OPEN + thiếu NetPol ingress hoặc chạy Root/Privileged.
- **Khối 3 — Dynamic Playbooks PB-01..PB-03** (FAIL có `replay_params` để phát lại hoạt ảnh):
  - `PB-01 External → Crown Jewel`: entry `EXTERNAL`/Public Ingress tới DATA/Crown Jewel.
  - `PB-02 Phishing → Privilege Escalation`: People `STANDARD_USER`/`OPERATOR` leo thang tới `PRIVILEGED_ADMIN` hoặc chạm DATA.
  - `PB-03 Admin / Vendor Bypass`: admin thiếu MFA/PAM hoặc Vendor EXTERNAL `OPERATOR` tới DATA mà không qua DMZ/WAF.
  - Không có candidate: PB-02/PB-03 trả `PASS`; PB-01 thiếu entry/target trả `NEEDS_CHECK`.
- **Khối 4 — Blast Radius (Assume Breach)**: top 10 node DMZ/APP theo số tài sản lan tới, `%`, crown jewel keys; `blast_radius_total` tổng số candidate.
- **Khối 5 — Choke Points**: top 3 node xuất hiện nhiều nhất trên các đường FAIL, kèm `path_count`, `cut_count`, khuyến nghị tiếng Việt (bật MFA/PAM, bật WAF/NetPol, phân đoạn dữ liệu…).
- **Fast path**: khi chưa có risk active, dùng BFS reachability thay vì gọi simulator; khi có risk dùng `simulate_attack` (blast radius `collect_steps=False`). Perf test 100/300 và 500/2000 đạt < 500ms (benchmark ~4ms / ~28ms).
- **Schema/API/Service**: `backend/app/schemas/posture.py` (`PostureCheckResponse` + nested models); `simulation_service.run_posture_check` nạp thêm `unmapped_va_queue` và audit `posture.checked`; route `POST /projects/{project_id}/simulations/posture-check` (`_reader`, response_model `PostureCheckResponse`).
- **UI** `PostureSuiteDrawer.tsx`: Drawer title `Kiểm tra chuẩn — Posture Suite`, width `xl`; hiển thị confidence score `posture-confidence-score`, reasons, drift warnings, Top Choke Points, bảng Blast Radius, checks `posture-check-${id}` + status `posture-status-${id}`, nút `Xem hoạt ảnh` `posture-replay-${id}` gọi `controller.replayPlaybook(check.replay_params)`, nút `Chạy lại` `posture-refresh`, loading `posture-loading`; block `posture-verified-ingest` hiển thị nhãn tiếng Việt **`Đã xác thực từ Ingest`** + `x/y cờ phơi nhiễm được xác thực từ ingest` (không còn chuỗi `VERIFIED_INGEST` trên UI).

## 6. Migration 0005/0006/0007 + RLS 14 bảng

- **Migration** `0005_attack_simulation` (down_revision `0004_rbac_va_optimized`):
  - `diagram_risks`: rủi ro gắn NODE/FLOW, `condition_tree` JSONB, `required_privilege`/`granted_privilege`, `sources` JSONB array, unique index chống trùng rule theo target.
  - `attack_scenarios`: kịch bản lưu sẵn, unique `(project_id, name)`, FK entry/target asset.
  - Unique constraint `flows(project_id, flow_id)` phục vụ FK rủi ro theo flow.
- **RLS**: `ENABLE` + `FORCE ROW LEVEL SECURITY` trên cả 2 bảng mới; policy `SELECT` cho `VA_LEAD`, `VA_ENGINEER`, `DEV_INFRA`; `INSERT/UPDATE/DELETE` chỉ `VA_LEAD`, `VA_ENGINEER`; `PLATFORM_ADMIN` không có policy (0 dòng, ghi bị từ chối). **Migration 0007** bổ sung bảng `ingest_jobs` + RLS (xem mục 14); tổng **14 bảng** có RLS trong hệ thống.
- **RBAC API**: `DEV_INFRA` chỉ đọc risks/scenarios, không chạy auto-generate/ai-enrich/simulation ghi; `PLATFORM_ADMIN` nhận 403 ở mọi API dữ liệu dự án.

## 7. Word Posture & Kill Chain + Preview

- `WordExporter` mở rộng mục 9 thành **9. Kịch bản Đường tấn công & Đánh giá Tự động (Posture & Kill Chain)**:
  - **9.1 Đánh giá Tự động (Posture Suite)**: điểm tin cậy mô hình, lý do trừ điểm, cảnh báo Drift/Shadow Assets, bảng checks TC/PB, Top Choke Points, bảng Blast Radius.
  - **9.2 Kill Chain**: tên kịch bản, điểm bắt đầu, mục tiêu, tác nhân (nhãn tiếng Việt), bậc quyền cao nhất (nhãn tiếng Việt), số node chạm/điểm chặn/cần xác minh, bảng bước (pha, node/flow, kỹ thuật, trạng thái, bậc quyền trước → sau, nhật ký khai thác).
- `ReportBundle` thêm `posture: dict`; `report_service` build posture từ `run_posture_suite(assets, flows, risks, finding_rows, unmapped_rows)` và trả trong preview `posture`.
- **Không bao giờ xuất** SAC Exploit Notes hoặc VA Raw Evidence; preview Word trên KPI Dashboard hiển thị cùng mục 9.1 + 9.2 và nút tải `.docx`.

## 8. Frontend — tái cấu trúc & Evidence/Posture UI

- **Cấu trúc mới**:
  - `frontend/src/lib/simulation/`: `types.ts` (toàn bộ simulation/risk/posture types; `lib/types.ts` re-export), `conditionLabels.ts` (labels/conditionSummary/defaultConditionForTarget/privilegeLabel + `POSTURE_STATUS_LABELS`, `POSTURE_GROUP_LABELS`), `playback.ts` (`prefersReducedMotion`, `usePrefersReducedMotion`, `stepDelayMs`), `index.ts`.
  - `frontend/src/components/diagram/simulation/`: `ConditionBuilder.tsx`, `RiskListTab.tsx` (rename từ RiskPanel, export alias `RiskPanel`), `SimulationOverlay.tsx`, `ExploitationLogPanel.tsx`, `SimulationToolbar.tsx`, `WhatIfDrawer.tsx`, `SimulationWorkspace.tsx`, `PostureSuiteDrawer.tsx` + tests `ConditionBuilder.test.tsx`, `SimulationOverlay.test.tsx`, `PostureSuiteDrawer.test.tsx`.
  - `frontend/src/lib/diagram/riskUtils.ts` rút gọn re-export từ `simulation/conditionLabels` + giữ `SEVERITY_RANK`, `summarizeRisks`, `risksForAsset`, `risksForFlow`.
- **Hook** `useSimulation.ts`: thêm `reducedMotion`, posture state (`posture`, `postureLoading`, `postureOpen`, `setPostureOpen`, `runPostureCheck`, `openPostureCheck`, `replayPlaybook`), playback dùng `stepDelayMs(speed, reducedMotion)`, reset posture khi đổi project.
- **Evidence UI**: `assetDrawerUtils.ts` thêm `FLAG_SOURCES_KEY`, `FLAG_SOURCE_LABELS`, `flagSourceLabel`, `flagSourcesFromSelectors`; labels 3 cờ danh tính `Đã bật MFA`, `Quản lý đặc quyền PAM/JIT`, `Thiết bị có EDR`; `AssetDrawerSections` render tag nguồn; `AssetDrawer` ẩn `_flag_sources` khỏi selector rows, hiển thị tag nguồn People, toggle đánh dấu `MANUAL`; `DiagramModals` labels People; `helpers.ts` `formatSelectorChips` bỏ qua `_flag_sources`.
- **KPI Dashboard**: preview Word mục 9 mới, thêm khối `word-posture-suite` (confidence, reasons, drift, checks table, choke points, blast radius), kill chain bắt đầu `9.2`.
- **Thư viện Draw.io offline**: `deploy/drawio/sac-threat-modeling.xml` **25 entries** (thêm `People / Actor`), giữ built-in Kubernetes / Network 2018 / Cisco 19; không CDN, không font ngoài, không thư viện chart/animation ngoài.
- **Theme**: giữ Flat Slate + Blue, bo góc 8/10/12px, không lộ snake_case/JSON thô; animation mô phỏng CSS thuần + `prefers-reduced-motion`.

### Hotfix UI theo 6 mục phản hồi nghiệm thu

- **Menu `⋯` theo ngữ cảnh**: `StudioMoreMenu.tsx` (182 dòng) gom thao tác phụ ở `DiagramStudioHeader` (Xuất PNG/SVG, toàn màn hình, lớp rủi ro, XML...); `SimulationToolbar` còn 1 hàng gọn (Tạm dừng/Tiếp tục/Chạy lại, Kiểm tra chuẩn, What-if) với menu `sim-more-menu` chứa Tự sinh rủi ro, tốc độ, actor mode, tên kịch bản, lưu kịch bản; card rủi ro gọn 1 nút nhanh + `⋯` (`risk-more-*`).
- **Canvas mô phỏng rộng thoáng**: 4 zone rộng 1176px, zoom 78%, Inspector tự thu gọn (0px), log đáy thu/mở 210px/38px; chip rủi ro cạnh nối căn giữa ngay dưới pill giao thức (`labelX`, `labelY + 18px`), không chồng node/zone; node simulation rộng 220px, chip `N rủi ro` nằm góc phải dòng header cạnh badge severity, cờ `Public Ingress · No NetPol` hiển thị đủ không bị cụt.
- **Màu trạng thái**: `BLOCKED`, khiên What-if và badge chặn dùng emerald (`#059669`, `emerald-50/200/700`), không còn đỏ cho trạng thái bị chặn.
- **AssetDrawer/FlowDrawer**: không tràn mép phải; footer chỉ còn `Đóng` ở tab Rủi ro (ẩn `Lưu thay đổi`); bỏ lặp MITRE trên card rủi ro; toast gọn `Đã tự sinh rủi ro — N mới`; sidebar hiển thị `v4.2 · Air-gapped`.
- **Word preview**: nền trắng đục (`rgb(255, 255, 255)`, opacity 1) và tự cuộn tới Mục 9.

## 9. Kiểm thử & nghiệm thu

### Backend — `cd backend && ../.venv/bin/python -m pytest -q`

- **910 passed, 1 warning** (79.11s): 843 test v4.1 giữ nguyên + **67 test M4**.
- Test M4: `test_knowledge_pack.py` (6, gồm static rule linter), `test_risk_generator.py` (5, gồm confidence theo Evidence Grounding), `test_attack_simulator.py` (7, gồm lọc actor_mode), `test_m4_api.py` (5, gồm posture-check API + audit), `test_word_exporter.py` (3, gồm Posture & Kill Chain), `test_golden_oracle_suite.py` (10, 6 oracle fixtures + trần confidence 65% khi 0 flows/tỷ lệ cô lập cao), `test_control_flip.py` (6, 5 pure flips + 1 API DB unchanged), `test_simulation_perf.py` (2, 100/300 và 500/2000 < 500ms), `test_evidence_grounding.py` (3), `test_va_nessus.py` (10, parser Nessus XML + compliance separation + CVSS metadata + multipart streaming 5–10MB + VERIFIED_INGEST + migration 0006 + trần confidence 65%), `test_ingest_jobs.py` (6, multi-file 2 file demo, streaming ~8MB/2000 findings, QUEUED→RUNNING→COMPLETED, hủy CANCELLING→CANCELLED + xóa sạch temp + audit, DTD/ENTITY → FAILED + cleanup + audit, RBAC/validation), bổ sung `test_ai_zero_leak_200.py` (identity flags projection), `test_rls_isolation.py` (RLS 14 bảng + RBAC `diagram_risks`/`attack_scenarios`/`ingest_jobs`), `test_ingestion_api.py` (`_flag_sources` VERIFIED_INGEST), `test_rbac_va_optimized.py` (cập nhật allowed statuses thêm `NEEDS_CHECK`), `test_airgap_compose.py` (nginx cho phép job VA nền lớn, không buffer).
- Fixtures oracle: `backend/tests/oracle_fixtures.py` (6 oracle: happy path, blocked, conditional, escalation, toxic, shadow/confidence).

### Frontend — `cd frontend && npm run build && npm test -- --run`

- Build sạch: `dist/assets/index-FIY2tjgw.js` (gzip 137.5 kB), `dist/assets/index-cbIgLBgU.css` (gzip 8.5 kB).
- **28 files / 127 tests passed** (v4.2.1): 83 test v4.1 + 37 test M4 + 7 test v4.2.1 (`DiagramStudio.test.tsx` lên 11 tests gồm 3 Focus Mode draw/visual/simulate + Esc, `AppShell.test.tsx` 2 tests user popover + focus mode ẩn sidebar/topbar không remount, `FindingsBoard.test.tsx` 2 tests filter bar 1 dòng + `⋯` chứa Jira sync, `ProjectsPage.test.tsx` 1 test header/row `⋯` + đổi tên); cập nhật `RiskAcceptance.test.tsx` (copy snapshot trong row `⋯`) và `AiAdvisory.test.tsx` (dismiss trong row `⋯`).

### Live Chromium 4 vai trò — `node scripts/verify_4_live.mjs`

- **35/35 checks passed**; log `/tmp/verify_4_live.log`, report `/tmp/verify_4_report.json`.
- Kịch bản end-to-end: đăng nhập 4 vai trò → kiểm tra sidebar `v4.2 · Air-gapped` → thêm People `people-customer` (`STANDARD_USER`) và `people-admin` (`PRIVILEGED_ADMIN`) qua UI (4 bậc + 3 cờ, drawer không tràn phải) → kiểm tra Evidence Grounding `_flag_sources` = `MANUAL` + tag `Khai báo tay` → seed graph 5 asset / 4 flow / 2 finding → tự sinh **42 rủi ro** (toast gọn `Đã tự sinh rủi ro — N mới`) → sửa condition AND/OR (OR persisted) → kiểm tra card rủi ro gọn 1 nút nhanh + `⋯`, không lặp MITRE, footer tab Rủi ro chỉ `Đóng` → bấm **Kiểm tra chuẩn** mở `PostureSuiteDrawer`: confidence **40%**, 7 checks (1 PASS / 6 FAIL), Top Choke Points, Blast Radius, TC-04, PB-01, 3 nút `Xem hoạt ảnh` → bấm replay PB-01 chạy overlay + Live Exploitation Log → chạy mô phỏng từ `people-customer` tới `db-core`: canvas rộng 1176px/zoom 78% đủ 4 zone, toolbar 1 hàng 57px có `⋯`, Inspector 0px, log đáy 210px, chip rủi ro cạnh nối căn giữa dưới pill (centerDelta 0, verticalGap 7px sau scale, 0 overlap node/zone), chip node ở header, cờ `Public Ingress · No NetPol` không bị truncate, đếm log 17 khai thác / 7 bị chặn / 12 cần xác minh khớp 36 bước và không có T1566 giả → chạy từ `people-admin` tới `db-core` → What-if bật MFA + NetPol ingress/egress thấy **Đường tấn công đã bị chặn tại people-customer**, khiên emerald `#059669`, badge so sánh, rủi ro DB không đổi → lưu kịch bản → Word preview nền trắng đục đã cuộn tới Mục 9 + tải `.docx` có mục 9 Posture & Kill Chain (9.1 Posture Suite + 9.2 Kill Chain), không lộ notes/evidence → audit đủ 5 event (`risks.auto_generated`, `risk.updated`, `simulation.executed`, `scenario.saved`, `posture.checked`) → VA_ENGINEER chạy mô phỏng → DEV_INFRA chỉ đọc, auto disabled, ẩn AI/review → PLATFORM_ADMIN 403 → 0 console/page/CSP/external/failed/HTTP lỗi.
- **Ảnh nghiệm thu** `/tmp/verify_4/`:
  - `01-simulation-running.png` — mô phỏng đang chạy: canvas rộng đủ 4 zone (1176px, zoom 78%), toolbar 1 hàng có `⋯`, log đáy 210px; chip rủi ro cạnh nối căn giữa dưới pill, chip node ở header, cờ phơi nhiễm đủ chữ.
  - `02-what-if-blocked.png` — What-if bị chặn: khiên xanh lá emerald + bảng so sánh.
  - `03-people-form.png` — AssetDrawer People form đủ mép phải, không tràn, footer `Hủy` / `Lưu thay đổi`.
  - `04-risk-condition.png` — AssetDrawer tab Rủi ro & Điều kiện gọn nút có `⋯`, sạch lặp MITRE, footer chỉ `Đóng`.
  - `05-word-kill-chain.png` — Word preview nền trắng đục đã cuộn tới Mục 9 (9.1 Posture Suite + bảng checks/choke points/blast radius).
  - `06-posture-suite.png` — PostureSuiteDrawer: confidence, choke points, blast radius, TC/PB checks.
  - `07-posture-replay.png` — phát lại hoạt ảnh từ playbook FAIL.
  - `kill-chain.docx` — file Word tải thực tế.
- **Hồi quy v4.1 + v4.2.1**: `scripts/verify_3_live.mjs` đạt **68/68 checks**, 0 console/CSP/external/HTTP lỗi; log `/tmp/verify_3_live.log`, report `/tmp/verify_3_report.json`.

### Live Chromium nạp nhiều file chạy ngầm — `node scripts/verify_ingest_jobs_live.mjs`

- **27/27 checks passed**; log `/tmp/verify_ingest_jobs/run.log`, report `/tmp/verify_ingest_jobs/report.json`.
- Kịch bản end-to-end: đăng nhập `va-lead` → tạo dự án + 3 asset (`host-ubuntu` public ingress, `qwen2api`, `host-local`) → baseline posture bị trần **65%** (`flow_verification_cap {flows:0, isolated:3, total_assets:3, penalty:9}`, reason `Sơ đồ chưa có luồng ... giới hạn tối đa 65%`) → dropzone VA nhận `multiple` + accept `.csv,.nessus,.xml` → chọn đồng thời 2 file demo (3.1MB + 906KB, tổng `4 MB`), bỏ 1 file rồi thêm lại → bấm `Chạy Ingest VA` → `POST /projects/{pid}/ingest/va/jobs` trả **202** job `QUEUED` (`files_total=2`, `bytes_total=4,195,557`) → chuyển Findings, tự refresh tabs `VA-CVE 1` / `Compliance 112` → job `COMPLETED`: `records_processed=164`, `findings_created=113`, `findings_updated=0`, `compliance_processed=163`, `unmapped_groups=0`, `files_done=2/2`; `GET /ingest/va/jobs` list + detail đúng; widget `Đã nạp VA 100%` + toast `Nạp VA hoàn tất — 164 bản ghi · +113 finding mới, 0 cập nhật`; Inspector summary `164 bản ghi · +113 finding mới ... Compliance: 163 bản ghi · 0 nhóm unmapped · 2/2 file`; Findings rows có `SSL Certificate Cannot Be Trusted` + `Checklist cấu hình an toàn máy chủ Ubuntu`; API findings 113 (1 VA-CVE Medium + 112 Compliance: 91 High OPEN + 21 Low NEEDS_CHECK), flags `VERIFIED_INGEST` 5/6, 0 unmapped; KPI `113 / 1 / 112`; posture sau ingest vẫn **65%** (`flow_verification_cap penalty=26`, `flag_evidence 5/6 penalty=3`, reason `chưa có luồng` + `65%`); mở `PostureSuiteDrawer` thấy score `65%`, reason, nhãn **`Đã xác thực từ Ingest`** + `5/6`, không còn `VERIFIED_INGEST`; audit `va.ingest_job_queued` + `va.ingest_completed` đủ metadata.
- **Job nền file lớn 56MB / 120.000 bản ghi**: upload 202 → chuyển Findings tab Compliance, widget đang chạy `Đang nạp VA 50%`, `Đang xử lý file 1/1 · 28.500 bản ghi`, nút `Hủy` → chụp ảnh → job `COMPLETED` `records_processed=120000`, `compliance_processed=120000`, `findings_created=0`; Findings tự refresh (GET `/findings` 8 → 10); job lớn thứ 2 chạy trên KPI: widget vẫn hiển thị khi chuyển trang, KPI tự refresh (GET `/kpi` 0 → 2), KPI giữ `113 / 112`; job lớn thứ 3 bấm `Hủy` khi đang `RUNNING` → `CANCELLED` (`records_processed=3.500`), widget `Đã hủy nạp VA` / `Đã hủy · 3.500 bản ghi đã xử lý`, toast, audit `va.ingest_cancel_requested` + `va.ingest_cancelled`, thư mục tạm `/tmp/sac_va_ingest` trong container backend sạch (`""`); 4 request upload đều là `multipart/form-data` tới `/ingest/va/jobs`; 0 console/page/CSP/external/failed/HTTP lỗi.
- **Ảnh nghiệm thu** `/tmp/verify_ingest_jobs/`:
  - `01-findings-widget-running.png` — Findings tab `Compliance 112`, widget góc dưới-phải `Đang nạp VA 50%`, `Đang xử lý file 1/1 · 28.500 bản ghi`, thanh tiến độ, nút `Hủy`.
  - `02-posture-drawer-65.png` — `PostureSuiteDrawer` score `65%`, reason trần 65%, block `Đã xác thực từ Ingest 5/6`, `TC-04 PASS`.
- **Hồi quy sau thay đổi**: `scripts/verify_4_live.mjs` **35/35 checks**, `scripts/verify_3_live.mjs` **68/68 checks** (v4.2.1), 0 console/page/CSP/external/failed/HTTP lỗi.

## 10. LOC các file mới M4 (production + test)

| Nhóm | File | LOC |
|---|---|---:|
| Migration | `backend/alembic/versions/0005_attack_simulation.py`, `0006_va_compliance_metadata.py` | 142 + 211 |
| Model/Schema | `backend/app/models/risk.py`, `backend/app/schemas/risk.py`, `backend/app/schemas/posture.py` | 130 + 190 + 59 |
| Knowledge | `catalog.py`, `loader.py`, `__init__.py`, 5 YAML (10 rule/file) | 104 + 158 + 2 + 1,423 |
| Engines | `condition_eval.py`, `risk_generator.py`, `attack_simulator.py`, `posture_suite.py` | 196 + 309 + 517 + 592 |
| Services/Routes | `risk_service.py`, `simulation_service.py`, `evidence_service.py`, `routes/risks.py`, `routes/simulations.py` | 437 + 190 + 75 + 138 + 90 |
| Frontend lib/hook | `lib/simulation/{types,conditionLabels,playback,index}.ts`, `lib/diagram/riskUtils.ts`, `hooks/useSimulation.ts` | 407 + 53 + 478 |
| Frontend components | `ConditionBuilder`, `RiskListTab`, `SimulationOverlay`, `ExploitationLogPanel`, `SimulationToolbar`, `WhatIfDrawer`, `SimulationWorkspace`, `PostureSuiteDrawer`, `StudioMoreMenu` | 433 + 460 + 175 + 154 + 359 + 283 + 85 + 230 + 182 |
| Frontend tests mới | `ConditionBuilder.test.tsx`, `SimulationOverlay.test.tsx`, `PostureSuiteDrawer.test.tsx`, `PeopleRisk.test.tsx`, `SimulationToolbar.test.tsx`, `FindingsBoard.test.tsx`, `useDiagramRegistry.test.tsx` | 95 + 253 + 116 + 274 + 150 + 121 + 60 |
| Backend tests mới | `oracle_fixtures.py`, `test_knowledge_pack`, `test_risk_generator`, `test_attack_simulator`, `test_m4_api`, `test_word_exporter`, `test_golden_oracle_suite`, `test_control_flip`, `test_simulation_perf`, `test_evidence_grounding` | 306 + 193 + 282 + 228 + 230 + 161 + 91 + 131 + 81 + 120 |
| VA Nessus adapter | `va_nessus.py`, `va_auto.py`, `test_va_nessus.py` | 350 + 49 + 746 |
| Live script | `scripts/verify_4_live.mjs` | 850 |
| Nhịp 0007 backend | `0007_ingest_jobs.py`, `models/ingest_job.py`, `schemas/ingest_job.py`, `services/ingest_worker.py` | 87 + 56 + 30 + 407 |
| Nhịp 0007 frontend | `contexts/IngestJobContext.tsx`, `components/layout/IngestProgressWidget.tsx` | 329 + 151 |
| Nhịp 0007 tests | `test_ingest_jobs.py`, `IngestJobContext.test.tsx`, `IngestProgressWidget.test.tsx`, `InspectorIngestTab.test.tsx` | 344 + 243 + 119 + 80 |
| Nhịp 0007 live script | `scripts/verify_ingest_jobs_live.mjs` | 682 |

Tổng file mới M4 (không gồm docs): **15,677 dòng** — production backend + frontend mới: **9,721 dòng**; test mới: **4,424 dòng**; live script: **1,532 dòng** (trong đó nhịp 0007 bổ sung 2,528 dòng).

### File sửa chính (LOC hiện tại, không phải diff)

| Nhóm | File | LOC |
|---|---|---:|
| Backend production | `routes/assets.py`, `services/ingestion_service.py`, `ports/exporter.py`, `services/report_service.py`, `adapters/word_exporter.py`, `ai_gateway/projection.py`, `engines/k8s_analyzer.py`, `models/__init__.py` | 106 + 277 + 43 + 360 + 415 + 179 + 481 + 53 |
| Backend tests | `test_ingestion_api.py`, `test_ai_zero_leak_200.py`, `test_hardening_backend.py`, `test_rls_isolation.py` | 409 + 257 + 357 + 538 |
| Frontend production | `lib/types.ts`, `lib/diagram/{catalog,helpers,forms,themeTokens,layout,routing}.ts`, `AssetDrawer`, `AssetDrawerSections`, `assetDrawerUtils`, `DiagramModals`, `FlowDrawer`, `TopologyView`, `TopologyNode`, `TopologyEdge`, `InspectorAssetsTab`, `assetIcon`, `DiagramStudioHeader`, `useDiagramRegistry`, `useDiagramCanvas`, `DiagramStudio`, `KpiDashboard`, `Drawer`, `Modal`, `theme.css`, `AppShell`, `useSimulation` | 7,319 |
| Frontend tests | `diagramDraft.test.ts`, `DiagramStudio.test.tsx`, `KpiDashboard.test.tsx`, `PeopleRisk.test.tsx`, `SimulationOverlay.test.tsx`, `VisualTopology.test.tsx` | 2,342 |
| Nessus support | `ports/va_ingestor.py`, `adapters/__init__.py`, `schemas/ingestion.py`, `nginx.conf`, `InspectorIngestTab.tsx`, `useDiagramRegistry.ts` | 25 + 88 + 27 + 53 + 135 + 205 |
| Live script | `scripts/verify_3_live.mjs` (cập nhật selector menu `⋯` + kỳ vọng thư viện 25 entries) | 2,111 |

Tổng LOC hiện tại của các file sửa: **15,780 dòng** (không tính diff).

## 11. Vận hành & migration

```bash
# 1) Migration (đã apply lên live DB: 0004_rbac_va_optimized -> 0005_attack_simulation -> 0006_va_compliance_metadata -> 0007_ingest_jobs)
cd backend && ../.venv/bin/alembic upgrade head

# 2) Rebuild stack
docker compose -f deploy/docker-compose.yml --env-file deploy/.env --profile sso up -d --build --force-recreate backend frontend drawio-offline

# 3) Kiểm thử
cd backend && ../.venv/bin/python -m pytest -q
cd frontend && npm run build && npm test -- --run
export PATH="$HOME/.local/node/bin:$PATH"
node scripts/verify_4_live.mjs
node scripts/verify_3_live.mjs
node scripts/verify_ingest_jobs_live.mjs
```

## 12. Ghi chú

- Giữ bất biến v4.1: air-gapped 100% (0 external request/CDN), RBAC 4 vai trò, RLS ENABLE + FORCE trên mọi bảng mới (tổng **14 bảng**), Zero-leak AI, Flat Slate + Blue.
- `_flag_sources` là server-owned; frontend không gửi lên; backend giữ nguồn khi sửa selector; AI projection không gửi `selectors` nên không leak.
- What-if chỉ tồn tại trong RAM; không có endpoint nào ghi đè dữ liệu rủi ro/kịch bản từ What-if; Posture Suite chỉ đọc.
- `scripts/verify_3_live.mjs` được cập nhật selector menu `⋯` (`studio-more-menu`, `studio-more-export-png/svg`, `studio-more-fullscreen`, `studio-more-risk-overlay`) + kỳ vọng thư viện 25 entries + 21 options/6 groups để tiếp tục dùng làm hồi quy v4.1; `verify_1c_live.mjs` / `verify_2_live.mjs` vẫn là script lịch sử realm 5 vai trò cũ.
- Hotfix M4 không thay đổi schema/RLS/RBAC/Zero-leak/air-gapped; chỉ sửa logic confidence + lọc actor_mode ở engine, tối giản UI theo menu `⋯`, màu emerald cho trạng thái chặn, drawer không tràn phải, Word preview trắng đục; 5 ảnh nghiệm thu mới đã được chụp lại từ live stack.
- Nhịp 0007 giữ nguyên kiến trúc 1 backend/1 DB/1 frontend, không thêm Redis/Celery/thư viện UI/CDN/font ngoài; worker dùng `ThreadPoolExecutor(max_workers=2)` trong tiến trình backend, mỗi job mở session DB mới + RLS context của người tạo, streaming batch 500, luôn `shutil.rmtree` thư mục tạm trong `finally`; nginx route jobs `client_max_body_size 1024m`, `proxy_request_buffering off`, timeout 600s (route `/api/` cũ giữ 100m/300s).

## 13. Tinh chỉnh Nessus: tách Compliance khỏi VA-CVE, CVSS metadata + VERIFIED_INGEST, upload multipart + streaming iterparse

### 13.1 Tách Compliance khỏi VA-CVE

- **Parser** `backend/app/adapters/va_nessus.py`: `ReportItem` có `cm:compliance-result` được phân loại riêng:
  - `FAILED` → `jira_tag=COMPLIANCE`, `status=OPEN`, severity giữ High/Medium (theo item), tạo finding.
  - `WARNING` → `jira_tag=COMPLIANCE`, `status=NEEDS_CHECK`, severity `Low`, tạo finding; bỏ qua plugin signals để tránh suy diễn cờ từ cảnh báo thủ công.
  - `PASSED` → `jira_tag=COMPLIANCE`, `status=PASSED`, `evidence_only=True`; chỉ dùng cho evidence flags, **không tạo finding**, không vào correlation.
  - Nessus legacy không có `compliance-result` giữ nguyên hành vi `VA-CVE` để tương thích ngược; item Info `severity=0` vẫn bỏ.
- **Port/Correlator/Service**: `VaRecord` thêm `jira_tag`, `status`, `va_metadata`, `evidence_flags`, `evidence_only`; `va_correlator` mang đủ metadata/status/flags vào correlated/suppressed/unmapped; `va_service.run_va_ingestion` tách evidence-only khỏi correlation, trả thêm `compliance_failed`, `compliance_warning`, `compliance_passed`, `evidence_flags_updated`; bulk-bind hỗ trợ `COMPLIANCE`/`NEEDS_CHECK`/metadata/flags.
- **Schema/Model/API**: `findings.jira_tag` nhận `COMPLIANCE`; `findings.status` nhận `NEEDS_CHECK`; `findings.va_metadata` JSONB; `ACTIVE_FINDING_STATUSES` thêm `NEEDS_CHECK`; `updatable_fields` thêm `jira_tag`/`va_metadata`; serializer trả `va_metadata`.
- **Migration 0006** `0006_va_compliance_metadata` (down_revision `0005_attack_simulation`): thêm cột `va_metadata` JSONB, mở rộng `ck_findings_jira_tag_valid`/`ck_findings_status_valid`, thêm `ck_findings_va_metadata_object`, cập nhật `sac_findings_guard` để `DEV_INFRA` không sửa được `va_metadata`; downgrade đầy đủ. Đã apply live DB: `0005_attack_simulation -> 0006_va_compliance_metadata`.
- **KPI/Report/UI**: `kpi_service` tách `COMPLIANCE` khỏi `va_cve`, thêm block `compliance {total, by_severity, needs_check}`; `by_jira_tag` chỉ thêm key `COMPLIANCE` khi > 0 (giữ tương thích test cũ); Word preview/Word exporter thêm mục `5.4 Compliance (Nessus)` (chỉ khi có), Excel sheet 3 gồm cả `COMPLIANCE`; FindingsBoard thêm tab `Compliance` (`TM-Design | VA-CVE | Compliance | VEX đã lọc`), badge `NEEDS_CHECK`, drawer hiển thị `Metadata VA / Compliance`; KPI Dashboard thêm card `Compliance` + segment Compliance trong stacked bar.
- **TC-04/Attack Simulator**: `TC-04` và các rule `finding_match` hiện có lọc `jira_tag=VA-CVE`; `cvss_match` mặc định `jira_tag=VA-CVE`; compliance High OPEN trên public ingress **không** kích hoạt TC-04 hay risk/simulator.

### 13.2 CVSS vector + `cvss_match` + VERIFIED_INGEST

- **CVSS metadata**: bóc `cvss3_vector` (fallback `cvss_vector` CVSS2), `attack_vector` (`AV`), `privileges_required` (`PR`; CVSS2 `Au` map `N/S/M → N/L/H`), `cvss3_base_score`, `exploit_available`, `cisa-known-exploited`; lưu trong `findings.va_metadata` JSONB (không đoán từ port/plugin_type).
- **Condition leaf `cvss_match`** (`condition_eval.py`, `knowledge/loader.py`): lọc theo `attack_vector`, `privileges_required`, `min_cvss3_score`, `exploit_available`, `cisa_known_exploited`, `zones`, `privilege_tiers`, `jira_tag` (mặc định `VA-CVE`), `statuses`; Kleene TRUE/FALSE/UNKNOWN (thiếu metadata → UNKNOWN); validate trong knowledge loader; `risk_generator`/`attack_simulator` mang `va_metadata` vào context; risk confidence `VERIFIED` khi khớp `cvss_match`.
- **VERIFIED_INGEST từ Nessus**: plugin signals/compliance result sinh cờ `has_host_firewall`, `has_weak_tls_or_cleartext`, `runs_as_root_or_privileged`, `has_mfa`, `endpoint_edr`; `_apply_va_evidence_flags` cập nhật `assets.exposure_flags` và `selectors._flag_sources = VERIFIED_INGEST` (giữ `MANUAL` cho cờ khai báo tay như `is_public_ingress`); thêm 2 flag mới vào `EXPOSURE_FLAG_KEYS` + labels frontend; PostureSuiteDrawer thêm block `posture-verified-ingest` hiển thị nhãn tiếng Việt `Đã xác thực từ Ingest` + `x/y cờ phơi nhiễm được xác thực từ ingest`; confidence tăng khi cờ được xác thực (sau nhịp 0007 bị trần tối đa 65% nếu 0 flows/tỷ lệ cô lập cao).

### 13.3 Upload multipart + streaming iterparse + toast

- **Endpoint mới** `POST /api/v1/projects/{project_id}/ingest/va/upload` (multipart `file`, optional `ownership_rules` JSON string): giới hạn 100MB, `ValueError` → 422, audit `va.ingested` metadata thêm `source=upload`, `filename`, compliance counts, `evidence_flags_updated`; endpoint JSON `/ingest/va` giữ nguyên cho tương thích ngược.
- **Streaming**: `NessusVaIngestor.parse_stream` dùng `ET.iterparse` + `elem.clear()`/`root.clear()`, `_ForbiddenScanStream` chặn `<!DOCTYPE`/`<!ENTITY` trên toàn stream (kể cả xuất hiện muộn sau 5KB); `AutoVaIngestor.parse_stream` nhận diện Nessus/CSV qua `_PrefixedStream`; `IVaIngestor.parse_stream` là port method.
- **Nginx**: `client_max_body_size 100m`, `proxy_request_buffering off`, `proxy_read_timeout 300s`, `proxy_send_timeout 300s`.
- **Frontend**: `useDiagramRegistry.ingestVa` gửi `FormData` tới `/ingest/va/upload`; toast thêm `Compliance x FAILED / y NEEDS_CHECK / z PASSED`; `InspectorIngestTab` thêm `ingest-va-compliance-summary`; `stores/toast.ts` thay thế toast cùng `kind`, vẫn max 2, giữ top-center.

### 13.4 Kết quả test demo thực tế (2 file `.nessus` của Nam)

- `TEST_LOCAl_qkuxes.nessus` (3.2MB): **1 VA-CVE** — `NESSUS-51192` Medium `SSL Certificate Cannot Be Trusted`, host `127.0.0.1` → `host-local`; `va_metadata`: `AV=N`, `PR=N`, `cvss3_base_score=6.5`, `cvss_source=cvss3`, `cvss3_vector=CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`; flag `has_weak_tls_or_cleartext=True` với `_flag_sources=VERIFIED_INGEST`.
- `TEST_rqkwr5.nessus` (907KB): **163 bản ghi** = 91 `COMPLIANCE/OPEN/High` (FAILED) + 21 `COMPLIANCE/NEEDS_CHECK/Low` (WARNING, gồm 1 trên `qwen2api.docker.container`) + 51 `COMPLIANCE/PASSED` evidence-only; **0 VA-CVE**, **112 findings** tạo mới, **0 unmapped**; flags trên `host-ubuntu` (`100.126.196.30`): `runs_as_root_or_privileged=True`, `has_host_firewall=False`, `endpoint_edr=False`, `has_weak_tls_or_cleartext=False` (4 cờ `VERIFIED_INGEST`, `is_public_ingress` giữ `MANUAL`).
- **Tổng**: 113 findings = 1 VA-CVE Medium + 112 Compliance (91 High OPEN + 21 Low NEEDS_CHECK); 51 PASSED không tạo finding; re-ingest multipart idempotent (0 mới, 112 unchanged, `evidence_flags_updated=[]`); JSON endpoint cũ vẫn 200 (1 bản ghi, unchanged 1); DTD/ENTITY upload trả 422; audit đủ 4 event `va.ingested` (3 upload + 1 json) với compliance counts/evidence flags/filename.
- **KPI**: `va_cve.total=1` (Medium 1), `compliance.total=112` (High 91, Low 21, `needs_check=21`), `by_jira_tag={TM-Design:0, VA-CVE:1, COMPLIANCE:112}`; Word preview có mục `5.4 Compliance (Nessus)` + dòng KPI `0 / 1 / 112`.
- **Posture**: trước ingest confidence bị trần **65%** (`flag_evidence 0/1`, penalty 20; `flow_verification_cap` penalty 9); sau ingest vẫn **65%** (`flag_evidence 5/6`, penalty 3; `flow_verification_cap` penalty 26) do sơ đồ 0 flows; `TC-04` **PASS** dù `host-ubuntu` là public ingress + `runs_as_root_or_privileged=True` + 91 High compliance, chứng minh compliance không lẫn vào TC-04; `posture-verified-ingest` hiển thị `Đã xác thực từ Ingest 5/6`.
- **UI**: Findings tabs `TM-Design 0 | VA-CVE 1 | Compliance 112 | VEX đã lọc 0`; tab VA-CVE 1 dòng `SSL Certificate Cannot Be Trusted`; tab Compliance 112 dòng (High OPEN + Low NEEDS_CHECK); drawer VA-CVE hiển thị `ATTACK VECTOR N`, `PRIVILEGES REQUIRED N`, `CVSS3 BASE SCORE 6.5`, `CVSS3 VECTOR`; drawer Compliance hiển thị `COMPLIANCE RESULT FAILED` + `CHECK ID`; toast `Ingest VA hoàn tất — 163 bản ghi, 112 khớp, 0 VEX suppressed, 0 nhóm unmapped · Compliance 91 FAILED / 21 NEEDS_CHECK / 51 PASSED`; 0 console/page/CSP/external/HTTP lỗi.
- **Ảnh nghiệm thu mới** `/tmp/verify_nessus_v2/`:
  - `01-findings-compliance-tabs.png` — Findings tách tab `VA-CVE 1` vs `Compliance 112`, bảng Compliance có High OPEN + Low NEEDS_CHECK.
  - `02-posture-verified-ingest.png` — ảnh lịch sử trước khi áp trần 65% (confidence 91%, nhãn cũ `VERIFIED_INGEST 5/6`); ảnh hiện tại `/tmp/verify_ingest_jobs/02-posture-drawer-65.png` hiển thị `65%`, `Đã xác thực từ Ingest 5/6`, `TC-04 PASS`.
  - `00-ingest-summary.png` — summary ingest 163 bản ghi / 112 khớp / Compliance 91-21-51 / VERIFIED_INGEST 1 asset.
- **Kiểm thử sau tinh chỉnh + nhịp 0007 + v4.2.1**: Backend **910 passed** (843 v4.1 + 67 M4; `test_va_nessus.py` 10 tests, `test_ingest_jobs.py` 6 tests); Frontend **28 files / 127 tests**; Live M4 **35/35 checks**; hồi quy v4.1 + v4.2.1 **68/68 checks**; live Nessus compliance **28/28 checks** (script lịch sử `/tmp/test_nessus_live_v2.mjs` trước trần 65%/nhãn cũ, report `/tmp/verify_nessus_v2_report.json`); live ingest jobs **27/27 checks** (`scripts/verify_ingest_jobs_live.mjs`, report `/tmp/verify_ingest_jobs/report.json`).
- **LOC chính sau tinh chỉnh + nhịp 0007**: `va_nessus.py` 350, `va_auto.py` 49, `va_service.py` 367, `va_correlator.py` 232, `condition_eval.py` 329, `kpi_service.py` 127, `ingestion.py` 576, `0006_va_compliance_metadata.py` 211, `0007_ingest_jobs.py` 87, `ingest_worker.py` 407, `test_va_nessus.py` 746, `test_ingest_jobs.py` 344; frontend `FindingsBoard.tsx` 503, `KpiDashboard.tsx` 747, `PostureSuiteDrawer.tsx` 240, `useDiagramRegistry.ts` 226, `InspectorIngestTab.tsx` 202, `IngestJobContext.tsx` 329, `IngestProgressWidget.tsx` 151, `FindingsBoard.test.tsx` 121, `useDiagramRegistry.test.tsx` 79, `IngestJobContext.test.tsx` 243, `IngestProgressWidget.test.tsx` 119, `InspectorIngestTab.test.tsx` 80. Tổng file mới M4 (không gồm docs) **15,677 dòng**.

## 14. Nạp nhiều file VA chạy ngầm (migration 0007 + 14 bảng RLS)

### 14.1 Migration 0007 + model/schema

- **Migration** `backend/alembic/versions/0007_ingest_jobs.py` (down_revision `0006_va_compliance_metadata`): tạo bảng `ingest_jobs` gồm `job_id` UUID PK, `tenant_id`, `project_id`, `created_by`, `job_type`, `status`, `files_total`, `files_done`, `current_file`, `bytes_total`, `records_processed`, `findings_created`, `findings_updated`, `compliance_processed`, `unmapped_groups`, `error_message`, `created_at`, `updated_at`, `finished_at`; composite FK `(tenant_id, project_id) → projects(tenant_id, project_id)`, check constraints cho `job_type`/`status`/số đếm không âm, 3 index (project + created_at, status, tenant); `ENABLE` + `FORCE ROW LEVEL SECURITY`; policy `SELECT` cho `VA_LEAD`/`VA_ENGINEER`/`DEV_INFRA`, `INSERT/UPDATE/DELETE` chỉ `VA_LEAD`/`VA_ENGINEER`, `PLATFORM_ADMIN` 0 dòng; `GRANT SELECT, INSERT, UPDATE, DELETE ON ingest_jobs TO sac_app_user`; downgrade drop table. Đã apply live DB: `alembic_version = 0007_ingest_jobs`; tổng **14/14 bảng** RLS.
- **Model/Schema/Config**: `backend/app/models/ingest_job.py` (`IngestJob`, `INGEST_JOB_TYPES`, `INGEST_JOB_STATUSES`, export trong `models/__init__.py`), `backend/app/schemas/ingest_job.py` (`IngestJobOut`, `from_attributes=True`), `backend/app/core/config.py` thêm `ingest_tmp_dir: str = "/tmp/sac_va_ingest"`.

### 14.2 Streaming adapters + batch service

- **Port/Adapters**: `IVaIngestor.iter_stream` (default đọc `parse_stream`); `NessusVaIngestor.iter_stream` dùng `ET.iterparse` + `elem.clear()` + `root.clear()` + `_ForbiddenScanStream` chặn `DOCTYPE`/`ENTITY` trên toàn stream, yield theo host; `CsvVaIngestor.iter_stream` đọc incremental UTF-8-SIG + `csv.DictReader`; `AutoVaIngestor.iter_stream` đọc 2048 byte đầu rồi dispatch Nessus/CSV qua `_PrefixedStream` (có `readable()`).
- **Batch service**: `findings_service.upsert_findings` nhận optional `existing`, `links`, `collect_ids` để tái sử dụng cache qua batch; `va_service.process_va_batch` correlate + upsert findings + apply evidence flags + cập nhật unmapped queue + đếm compliance; giữ nguyên `run_va_ingestion` cũ cho endpoint đồng bộ.

### 14.3 Worker nền + hủy sạch

- **Worker** `backend/app/services/ingest_worker.py`: `ThreadPoolExecutor(max_workers=2)`, `submit_va_job`, `request_cancel`; `_job_tx` mở transaction mới + `set_rls_context` theo tenant/role/project_scope/subject người tạo job; worker mở session DB mới; streaming batch `BATCH_SIZE=500`; cập nhật tiến độ sau mỗi batch; kiểm tra cancel event mỗi record + DB status `CANCELLING` mỗi batch/file; trạng thái `QUEUED → RUNNING → COMPLETED`, hủy → `CANCELLED`, lỗi → `FAILED` + `error_message`; audit `va.ingest_completed`/`va.ingest_cancelled`/`va.ingest_failed`; luôn `shutil.rmtree(temp_dir)` trong `finally`.
- **API** `backend/app/api/routes/ingestion.py`: `POST /projects/{pid}/ingest/va/jobs` (multipart nhận `files[]` và fallback `files`, ghi chunk 1MB, trần 1GB/file + 2GB/lượt, tạo temp dir theo `job_id`, insert job `QUEUED` qua `rls_session` commit trước khi submit worker, trả **202** + job, audit `va.ingest_job_queued`); `GET /ingest/va/jobs` (limit 1..100, mới nhất trước); `GET /ingest/va/jobs/{job_id}`; `POST /ingest/va/jobs/{job_id}/cancel` (`COMPLETED`/`FAILED` → 409; `CANCELLED` → trả job; set `CANCELLING` + `request_cancel`; nếu không có event trong RAM thì set `CANCELLED` + audit `va.ingest_cancelled`; nếu có event audit `va.ingest_cancel_requested`). Giữ nguyên `/ingest/va` và `/ingest/va/upload`.
- **Nginx** `frontend/nginx.conf`: regex location `~ ^/api/v1/projects/[^/]+/ingest/va/jobs` với `client_max_body_size 1024m`, `proxy_request_buffering off`, `proxy_read_timeout 600s`, `proxy_send_timeout 600s`, `proxy_pass $backend_upstream`; giữ `/api/` 100m/300s và CSP/Draw.io nguyên vẹn.

### 14.4 Frontend: chọn nhiều file, context toàn app, widget tiến độ, XHR abort

- **Types/format**: `IngestJobStatus`, `IngestJob` trong `lib/types.ts`; `formatBytes` trong `lib/format.ts`.
- **Context** `frontend/src/contexts/IngestJobContext.tsx`: `IngestJobProvider` bọc `App`/`AppShell`; upload bằng `XMLHttpRequest` (`upload.onprogress`, `xhr.abort()`), `FormData` append `files[]`, token qua `ensureFreshToken`/auth store; sau 202 poll 1.5s bằng recursive `setTimeout` kể cả khi chuyển trang; terminal → tăng `refreshVersion[projectId]` + toast; cancel upload abort; cancel job gọi POST cancel và poll tới `CANCELLED`; `dismissJob`; cleanup abort/clear timer khi unmount.
- **Widget** `frontend/src/components/layout/IngestProgressWidget.tsx`: fixed bottom-right `z-[55]`, mặc định mở rộng, thu gọn pill `Đang nạp VA · {percent}%`; mở rộng hiển thị title/percent/phase (`Đang tải lên · x%`, `Đang xử lý file 2/5 · 1.450 bản ghi`, `Đang hủy…`, `Hoàn tất…`, `Đã hủy…`, `Thất bại…`), progress bar, nút `Hủy` (`ingest-widget-cancel`) khi active, nút `Đóng` (`ingest-widget-dismiss`) khi terminal; testids `ingest-progress-widget`, `ingest-progress-pill`, `ingest-progress-percent`, `ingest-progress-bar`, `ingest-progress-phase`, `ingest-widget-collapse`.
- **UI chọn file**: `FileDropzone` hỗ trợ `multiple`, `files`, `onFiles` (giữ API single cũ), reset input value sau change; `InspectorIngestTab` multi-file `.csv,.nessus,.xml`, merge/dedupe file, danh sách file + tổng dung lượng (`va-file-list`, `va-files-total-size`, `va-file-item-N`, `va-file-remove-N`), hint 1GB/file 2GB/lượt, nút `Chạy Ingest VA` disabled khi không có file hoặc job active, hiển thị upload progress + summary từ `IngestJob` (`ingest-va-summary`, `ingest-va-error`); `DiagramInspector`/`DiagramStudio`/`useDiagramRegistry` chuyển sang `vaFiles`, `onVaFilesChange`, `vaJob`, `vaUploadProgress`, `vaPhase`, `ingestVa` gọi `startVaJob`, reload registry khi `refreshVersion` tăng, reset `vaFiles` khi đổi project.
- **Auto refresh**: `FindingsBoard`, `KpiDashboard`, `TriageHub`, `AppShell` lắng nghe `refreshVersion`/`ingestVersion` để tự tải lại dữ liệu sau khi job terminal.
- **PostureSuiteDrawer**: đổi nhãn `VERIFIED_INGEST` → `Đã xác thực từ Ingest`; `PostureConfidenceComponent` thêm optional fields `flows`, `isolated`, `total_assets`; test `PostureSuiteDrawer.test.tsx` cập nhật assertion.

### 14.5 Trần confidence 65% khi 0 flows/tỷ lệ cô lập cao

- `backend/app/engines/posture_suite.py::_confidence`: nếu `flow_count == 0` hoặc `isolated_ratio >= 0.5` (tỷ lệ tài sản cô lập cao) thì các kiểm tra luồng chỉ ở mức `NEEDS_CHECK`; nếu raw score > 65 thì `score = 65`, thêm penalty `flow_verification_cap` + reason tiếng Việt (`"Sơ đồ chưa có luồng nên các kiểm tra luồng chỉ ở mức NEEDS_CHECK; điểm tin cậy bị giới hạn tối đa 65%"` hoặc `"{isolated}/{total} tài sản cô lập (tỷ lệ cao) nên các kiểm tra luồng chỉ ở mức NEEDS_CHECK; điểm tin cậy bị giới hạn tối đa 65%"`), thêm component `flow_verification_cap {flows, isolated, total_assets, penalty}`.
- Test cập nhật: `test_va_nessus.py` (before/after đều 65, cap penalty > 0, reason chứa "chưa có luồng" + "65%"), `test_golden_oracle_suite.py` thêm `test_confidence_cap_applies_with_zero_flows_or_high_isolated_ratio`.

### 14.6 Kiểm thử nhịp 0007

- Backend: `cd backend && ../.venv/bin/python -m pytest -q` → **910 passed, 1 warning** (79.11s); `test_rls_isolation.py` kiểm 14/14 bảng + RBAC `ingest_jobs`; `test_ingest_jobs.py` 6 tests; `test_airgap_compose.py` kiểm nginx route jobs.
- Frontend: `cd frontend && npm run build && npm test -- --run` → build sạch, **28 files / 127 tests passed** (v4.2.1); mới `IngestJobContext.test.tsx` (3: XHR progress + 202 + chuyển route giữ job + poll COMPLETED + refreshVersion + toast; abort upload; cancel running → CANCELLING → CANCELLED), `IngestProgressWidget.test.tsx` (4), `InspectorIngestTab.test.tsx` (3), `useDiagramRegistry.test.tsx` (2), `AppShell.test.tsx` (2), `ProjectsPage.test.tsx` (1).
- Live: `scripts/verify_ingest_jobs_live.mjs` **27/27 checks**; hồi quy `verify_4_live.mjs` **35/35**, `verify_3_live.mjs` **68/68** (v4.2.1); 0 console/page/CSP/external/failed/HTTP lỗi.



## 15. Nhịp v4.2.1 — Minimalism & Focus Mode Polish

> Giữ nguyên 100% logic nghiệp vụ, RBAC 4 vai trò, air-gapped, Flat Slate + Blue, không thêm thư viện ngoài. Chỉ thay đổi UI/UX: Focus Mode toàn màn hình, Global Topbar 1 User Popover, nén SimulationToolbar 1 dòng, tối giản header/filter/action toàn bộ tab còn lại.

### 15.1 Focus Mode toàn màn hình cho DiagramStudio

- **Context** `frontend/src/contexts/FocusModeContext.tsx`: `FocusModeProvider` bọc `AppShell`/widget/toast trong `App.tsx`; `useFocusMode()` trả `{focusMode, setFocusMode}` (default no-op).
- **AppShell không remount trang**: khi `focusMode=true`, `AppShell` ẩn Sidebar + Global Topbar bằng conditional render nhưng giữ nguyên cây `main`/`children` bằng key ổn định (`key="content"`, `key="main"`, `key="sidebar"`, `key="topbar"`) — canvas Draw.io, simulation state, Inspector state không bị mất; root có `data-focus-mode="true"`, `h-screen w-screen overflow-hidden`.
- **DiagramStudio** (`frontend/src/pages/DiagramStudio.tsx`):
  - Nút icon `Maximize2` 1 chạm `diagram-focus-quick` trên góc phải `DiagramStudioHeader` (aria-label/title `Toàn màn hình`).
  - Vào Focus Mode: lưu trạng thái Inspector trước đó vào `inspectorBeforeFocusRef`, tự đóng Inspector, ẩn hoàn toàn `DiagramStudioHeader` (`diagram-header`), `LintErrorBar`, banner gợi ý `DraftSuggestBar` (đã bỏ khỏi DOM; `Tự dựng nháp DFD` chuyển vào menu `⋯`), Sidebar và Global Topbar; root chuyển `fixed inset-0 z-40 h-screen w-screen`; gọi `requestFullscreen()` (có fallback CSS nếu trình duyệt từ chối) + lắng nghe `fullscreenchange`.
  - Thoát: nút `✕` (`focus-exit`, aria-label `Thoát toàn màn hình (Esc)`), phím `Escape` (bỏ qua khi có `[role="dialog"]` để không đóng nhầm Drawer/Modal), hoặc thoát native fullscreen; khôi phục Inspector như trước khi vào Focus Mode; cleanup `setFocusMode(false)` khi unmount.
  - **Draw Focus Pill** `FocusModePill.tsx`: pill trắng viền `slate-200` bóng nhẹ, góc trên-phải (`absolute right-3 top-3 z-50`), gồm select mode `focus-mode-select` (Vẽ/Xem/Mô phỏng), nút Primary nhỏ `focus-save` (Lưu, có dot `focus-save-dirty` khi dirty), icon Inspector `focus-inspector-toggle`, `⋯` `StudioMoreMenu` (Tự dựng nháp DFD, Kiểm tra lỗi XML, Nạp file XML, Tải lại canvas, Xuất PNG/SVG, Lớp rủi ro; ẩn item Toàn màn hình), `✕` `focus-exit`. VA_LEAD có **4 button** (Save/Inspector/More/Close) + 1 select, đạt trần ≤5 nút; DEV_INFRA không có Save còn 3 button.
  - **Draw.io**: giữ nguyên UI chuẩn để thư viện offline `SAC Architecture & DFD` 25 mẫu vẫn render đủ; iframe full 100vw×100vh (đo live 1440×900 = 100% viewport, đạt ≥92%).
  - **Visual/Simulate Focus**: `SimulationWorkspace` nhận `focusMode`, `inspectorOpen`, `onToggleInspector`, `onExitFocus`; bỏ border/rounded; `SimulationToolbar` trả thanh nổi `simulation-focus-bar` mép trên giữa gồm `Từ:` (`sim-entry-select`), `Đích:` (`sim-target-select`), Primary `▶ Chạy`/`⏸ Tạm dừng` (`sim-run`), `⋯` (`sim-more-menu`: Kiểm tra chuẩn, What-if, Inspector, Tự sinh rủi ro, Kịch bản, Tốc độ, Tác nhân), `✕` (`focus-exit`); log khai thác mặc định thu gọn **36px** (`exploitation-log-wrapper`), mở rộng 210px; Inspector focus là overlay `absolute right-0 top-0 z-30 w-[360px] shadow-xl`.
- **Dirty tracking** `useDiagramCanvas.ts`: thêm `savedXmlRef` + state `dirty`; reset khi load project/version/save thành công; so sánh XML hiện tại với bản đã lưu; `focus-save-dirty` hiển thị khi có thay đổi chưa lưu.

### 15.2 Global Topbar — 1 User Popover

- Bỏ 3 nút theme rời (`theme-light`/`theme-dark`/`theme-system`) và nút logout rời khỏi topbar.
- Thay bằng 1 button `user-menu-button` hiển thị `{username} · {role} ▾` (ví dụ `va-lead · VA_LEAD ▾`), mở popover `user-menu-panel` phẳng gồm nhóm `Giao diện` với 3 nút `Sáng`/`Tối`/`Hệ thống` (`theme-light`/`theme-dark`/`theme-system`, `aria-pressed`) + `Đăng xuất` (`logout-button`); click ngoài/Escape đóng popover; đổi theme áp dụng ngay và lưu `vaa.theme`.

### 15.3 Nén SimulationToolbar 1 dòng

- Normal mode: `simulation-toolbar` 1 dòng `h-10` (đo live 34px do root font-size 13.5px), nhãn nội tuyến `Từ:`/`Đích:`, giữ trực tiếp tối đa `Từ`, `Đích`, `▶ Chạy`, `Kiểm tra chuẩn`, `What-if`, `⋯`; các nút playback `Bước tiếp` (`sim-next`) / `Đặt lại` (`sim-reset`), tự sinh rủi ro, kịch bản, tốc độ, tác nhân chuyển vào menu `sim-more-panel`.
- Focus mode: thanh nổi gọn `simulation-focus-bar` như mục 15.1; log collapsed 36px, normal log 210px.

### 15.4 Tối giản header/filter/action toàn bộ tab còn lại

- **Component dùng chung**: `frontend/src/components/ui/MoreMenu.tsx` (nút `⋯` + panel menu, click ngoài/Escape, `useAnimatedPresence`, stopPropagation, item `{key,label,icon,onClick,testId,disabled,loading,danger}`); `Select` thêm prop `inline` (label nằm ngang dạng `Mức độ:` + select `h-8`) cho filter bar 1 dòng.
- **Findings** (`FindingsBoard.tsx`): header chỉ còn tiêu đề + `⋯` `findings-more-menu` chứa `Làm mới` (`findings-refresh`) và `Đồng bộ Jira` (`findings-sync-jira`, chỉ VA_LEAD); filter bar `findings-filter-bar` 1 dòng `h-10` (`flex-nowrap`, đo live 34px ≤56) gồm input placeholder `Tìm kiếm: tiêu đề, rule, fingerprint…` + 3 `Select inline` (`Mức độ`, `Trạng thái`, `Đội ngũ`).
- **KPI** (`KpiDashboard.tsx`): header chỉ `Xuất báo cáo ▾` Primary + `⋯` `kpi-more-menu` chứa `Làm mới` (`kpi-refresh`).
- **Dự án** (`ProjectsPage.tsx`): header chỉ `+ Tạo dự án` + `⋯` `projects-more-menu` chứa `Làm mới` (`projects-refresh`); mỗi dòng có `⋯` `project-row-more-*` gồm `Cài đặt dự án` (`project-open-settings-*`) và `Đổi tên dự án` (`project-rename-*`, chỉ VA_LEAD, dùng `PATCH /projects/{id}` sẵn có — không bịa endpoint archive/delete); modal đổi tên `project-rename-input`.
- **Triage Hub** (`TriageHub.tsx`): header giữ 1 Primary theo tab (`Chạy lại Rule` / `Phân tích AI`) + `⋯` `triage-more-menu` chứa `Làm mới` (`triage-refresh`).
  - `ComodelingQA.tsx`: mỗi câu hỏi 1 nút chính `Xác nhận TRUE` (`question-confirm-true`) + `⋯` `question-more-*` chứa `Xác nhận FALSE` / `Đặt lại UNKNOWN`.
  - `UnmappedQueue.tsx`: filter bar `unmapped-filter-bar` 1 dòng `h-10` với `Select inline` (`Asset đích`, `Owner`) + Primary `Gán hàng loạt` (`unmapped-bulk-bind`).
  - `AiAdvisory.tsx`: mỗi dòng 1 Primary `Chấp nhận` (`ai-accept`) + `⋯` `ai-row-more-*` chứa `Bỏ qua (False Positive)` (`ai-dismiss`).
- **Risk Acceptance** (`RiskOwnerSignoff.tsx`): header chỉ `+ Tạo đề xuất` (`risk-acceptance-new`) + `⋯` `risk-acceptance-more-menu` chứa `Làm mới` (`risk-acceptance-refresh`); mỗi dòng `Xem` + `⋯` `snapshot-row-more-*` chứa `Copy mã Snapshot` (`copy-snapshot`).
- **Cài đặt dự án** (`ProjectSettings.tsx`): bỏ refresh rời, đưa `Làm mới` (`settings-refresh`) vào `⋯` `settings-more-menu`; form thêm thành viên giữ thoáng; mỗi dòng thành viên có `⋯` `member-row-more-*` chứa `Xóa thành viên` (`member-remove`, danger).
- **Audit Log** (`AuditLogPage.tsx`): `⋯` `audit-more-menu` chứa `Làm mới` (`audit-refresh`) + `Xuất log (JSON)` (`audit-export`); filter bar `audit-filter-bar` 1 dòng `h-10` gồm input tìm kiếm + `Select inline` `Kết quả`.
- **Admin Health** (`AdminHealth.tsx`): bỏ nút refresh rời, đưa `Làm mới` (`admin-health-refresh`) vào `⋯` `admin-health-more-menu`.

### 15.5 Kiểm thử v4.2.1

- **Backend**: `cd backend && ../.venv/bin/python -m pytest -q` → **910 passed, 1 warning** (không sửa backend).
- **Frontend**: `cd frontend && npm run build && npm test -- --run` → build sạch, **28 files / 127 tests passed** (thêm 7 test: 3 Focus Mode trong `DiagramStudio.test.tsx`, 2 `AppShell.test.tsx`, 1 `FindingsBoard.test.tsx`, 1 `ProjectsPage.test.tsx`; cập nhật `RiskAcceptance.test.tsx`, `AiAdvisory.test.tsx`, `DiagramStudio.test.tsx`).
- **Live Chromium**:
  - `scripts/verify_3_live.mjs`: **68/68 checks**, 0 console/page/CSP/external/failed/HTTP lỗi; bổ sung check `focus_mode_draw_fullscreen_pill_esc` (root `fixed inset-0`, ẩn header/sidebar/topbar, frame 1440×900 = 100% viewport, pill 4 button, Inspector 0, Esc khôi phục), `focus_mode_simulate_floating_bar_collapsed_log_esc` (bar 3 button, canvas 1438×832, log 36px, Esc khôi phục log 210px), `global_topbar_user_popover` (0 nút theme rời, popover 3 theme + logout, đổi dark/light hoạt động), `findings_board_lists_tm_and_va` (filter bar 34px `nowrap`, `Đồng bộ Jira` + `Làm mới` trong `⋯`), `va_lead_risk_acceptance_ui` (`Tạo đề xuất`, copy snapshot trong row `⋯`).
  - `scripts/verify_4_live.mjs`: **35/35 checks**, 0 lỗi; cập nhật login wait `user-menu-button` và `sim-reset` trong menu `⋯`.
  - `scripts/verify_ingest_jobs_live.mjs`: **27/27 checks**, 0 lỗi; cập nhật login wait `user-menu-button`.
- **Ảnh nghiệm thu v4.2.1** `/tmp/verify_3/`:
  - `01-fullscreen-draw.png` — Focus Mode vẽ: Draw.io full 1440×900, ẩn Sidebar/Topbar/Header, pill trắng góc trên-phải (Vẽ / Lưu / Inspector / ⋯ / ✕), thư viện `SAC Architecture & DFD` vẫn đủ.
  - `02-fullscreen-sim.png` — Focus Mode mô phỏng: topology full màn hình, thanh nổi trên giữa (Từ / Đích / Chạy / ⋯ / ✕), log khai thác thu gọn 36px.
  - `03-findings-clean.png` — Findings tối giản: header chỉ tiêu đề + `⋯`, filter bar 1 dòng với nhãn nội tuyến, topbar `va-lead · VA_LEAD ▾`.

## 16. Nhịp v4.2.2 — Compact Diagram Shapes, Readable Typography & Clean Table Alignment

> Giữ nguyên 100% logic nghiệp vụ, RBAC 4 vai trò, 14/14 RLS, air-gapped 0 thư viện ngoài, Flat Slate + Blue. Chỉ chỉnh UI/typography/layout.

### 16.1 TopologyView — node gọn theo chữ

- **Metrics compact** (`frontend/src/lib/diagram/themeTokens.ts`): `PAD 10`, `COL_W 184`, `ZONE_GAP 176`, `HEADER_H 28`, `NODE_W 176`, `BEVEL_NODE_W 184`, `NODE_H 80`, `CYLINDER_H 88`, `ROW_GAP 14`, `DRAWIO_ROW_GAP 22`, `BEVEL 10`, `RIM_H 10`, `TOP_CORRIDOR_BASE 16`, `TOP_CORRIDOR_STEP 14`, `ZONE_TOP_BASE 40`, `RIGHT_PAD 16`, `SAME_LANE_OFFSET 56`, `SAME_LANE_STEP 28`, `CROSS_LANE_OFFSET 20`, `LABEL_GAP_MARGIN 8`, `FRAME_PAD_BOTTOM 12`, `LABEL_RESERVE 32`; `SIMULATION_METRICS` tương tự (`ZONE_TOP_BASE 36`, `RIGHT_PAD 20`, `CROSS_LANE_OFFSET 24`). Typography: node name **14.5px / 600**, node sub **11.5px / 400**, node badge **9.5px / 600**, edge label 11px / 500.
- **Catalog compact** (`frontend/src/lib/diagram/catalog.ts`): boxes `176×64` (svgHeight 80), cylinder `176×76` (svgHeight 88), identity `184×64` (svgHeight 80), icon types `68×56` (svgHeight 80), people `64×64` (svgHeight 84); Draw.io font 12–13px giữ `html=1`, `arcSize<=12`, `aspect=fixed`, `spacingTop=16` cho cylinder.
- **TopologyNode** (`frontend/src/components/diagram/TopologyNode.tsx`):
  - Node thường chỉ còn **1 dòng `asset_key` 14.5px đậm**, không truncate; bỏ hoàn toàn `Team-*`, `• ACTIVE`, mô tả loại thành phần dài khỏi shape.
  - Node People: tiêu đề là `actor_label` (ví dụ `Khách hàng`, `Quản trị viên`) 14.5px đậm + 1 dòng phụ bậc quyền (`Người dùng thường`, `Quản trị đặc quyền`).
  - Hàng badge gọn dưới node: `1 Critical` / `1 High` / `N rủi ro` + cờ nguy hiểm đang bật (`Public`, `No NetPol`, `Root`, `No MFA`) + lifecycle bất thường (`Sắp ngừng dùng`, `Legacy`); không hiện cờ an toàn. Testids mới `topology-node-finding-*`, `topology-node-flag-*`, `topology-node-lifecycle-*`; giữ `topology-node-key-*`, `topology-node-sub-*`, `topology-node-meta-*`, `topology-node-risk-*`.
  - Tooltip `title` trên node giữ đầy đủ `asset_key`, `owner_team`, loại thành phần, zone, lifecycle, exposure flags, findings, risks; `AssetDrawer` giữ nguyên.
  - Shape cân xứng: cylinder rim 10/ry 6, bevel 10, queue/monitor bar gọn; `edge_risk_badge_centered_no_overlap` vẫn xanh (centerDelta 0, verticalGap 7.9px sau scale, 0 overlap node/zone).
- **Layout** (`frontend/src/lib/diagram/layout.ts`): `frameH` dùng `NODE_H` thay hằng 84; `maxFrameBottom` dùng `FRAME_PAD_BOTTOM`; 4 zone Draw.io còn **1300×592** (trước 2048×786).

### 16.2 Draw.io Auto-Draft — nhãn gọn + auto-fit

- **Label HTML** (`frontend/src/lib/diagram/draftXml.ts`): tên chính 13px bold; People dùng `actor_label` + bậc quyền; lifecycle bất thường thêm dòng nhỏ; bỏ hoàn toàn `owner_team` và mô tả loại thành phần khỏi label cell. `pageWidth/pageHeight` động theo layout.
- **Auto-fit** (`frontend/src/components/DrawioEmbed.tsx`): thêm handle `fit()` gửi `{ action: "fit", border: 16, maxScale: 1 }`; tự gọi sau event `load`, sau `loadXml` (250ms) và khi container resize qua `ResizeObserver` (debounce 180ms). Focus Mode Draw.io tự fit **78%** (trước 29%), vẫn giữ UI chuẩn + thư viện offline `SAC Architecture & DFD` 25 mẫu.
- **Routing**: `ZONE_GAP 176` đủ chỗ pill giao thức kể cả độ lệch tâm node-gap vs zone-gap; `SAME_LANE_STEP 28` giữ live check `minLaneGap >= 28`; `CROSS_LANE_OFFSET 20` nằm trong `RIGHT_PAD 16 + PAD 10`.

### 16.3 Findings & đồng bộ bảng

- **DataTable** (`frontend/src/components/ui/DataTable.tsx`): `align-middle` cho `tr`, `th`, `td` (kể cả loading/empty), giữ `overflow-x-auto`.
- **StatusBadge** (`frontend/src/components/StatusBadge.tsx`): thêm `statusLabel()` — `OPEN`→`Mở`, `IN_PROGRESS`→`Đang xử lý`, `READY_FOR_RETEST`→`Chờ kiểm tra lại`, `NEEDS_CHECK`→`Cần kiểm tra`, `CLOSED`/`MITIGATED`/`RESOLVED`→`Đã xử lý`, `SUPPRESSED_BY_VEX`→`Đã lọc VEX`, `PENDING_DECOMMISSION`→`Sắp ngừng dùng`, `OBSOLETE`→`Legacy`; `title` giữ enum gốc, API/DB enum không đổi.
- **FindingsBoard** (`frontend/src/pages/FindingsBoard.tsx`): bỏ `OwnerTypeBadge` dưới cột `Đội ngũ`; `whitespace-nowrap` cho `Mức độ`, `Đội ngũ`, `Tài sản ảnh hưởng`, `Trạng thái`; chip tài sản 1 dòng; ẩn cột `Jira` khi toàn bộ dòng hiện tại không có `jira_issue_key`; filter/select/toast/drawer dùng nhãn tiếng Việt; nút drawer `Đóng finding`.
- **Đồng bộ bảng khác**: `RiskOwnerSignoff`, `AuditLogPage`, `ProjectsPage`, `ComodelingQA`, `UnmappedQueue`, `AiAdvisory`, `ProjectSettings` thêm `whitespace-nowrap` cho cột ngắn/actions, giữ `align-middle` toàn cục; không đổi logic/RBAC.

### 16.4 Kiểm thử v4.2.2

- **Backend**: `cd backend && ../.venv/bin/python -m pytest -q` → **910 passed, 1 warning** (không sửa backend).
- **Frontend**: `cd frontend && npm run build && npm test -- --run` → build sạch, **28 files / 132 tests passed** (thêm 5 test: `diagramDraft.test.ts` compact label/layout, `VisualTopology.test.tsx` people/compact badges, `FindingsBoard.test.tsx` localized status/owner one-line/Jira hidden/align-middle, `DrawioEmbed.test.tsx` fit action).
- **Live Chromium**:
  - `scripts/verify_3_live.mjs`: **71/71 checks**, 0 console/page/CSP/external/failed/HTTP lỗi; check mới `drawio_compact_zoom` (78%), `visual_topology_compact_typography` (không `Team-`/`ACTIVE`, font title >=14px, đo 14.5px), `findings_board_compact_alignment` (owner 1 dòng, không badge owner, không raw status, nhãn tiếng Việt, ẩn Jira, align-middle); cập nhật ngưỡng draft compact (`zoneGap >= 320`, `minVerticalGap >= 20`, zone rect >=150, `compactLabels` không `Team-`/mô tả).
  - `scripts/verify_4_live.mjs`: **36/36 checks**, 0 lỗi; check mới `people_node_compact_title` (`Khách hàng`/`Người dùng thường`, `Quản trị viên`/`Quản trị đặc quyền`, font 14.5px, không `Team-`/`ACTIVE`); `node_exposure_flags_not_truncated` dùng nhãn `Public`/`No NetPol`; simulation zoom **88%**, `edge_risk_badge_centered_no_overlap` xanh.
  - `scripts/verify_ingest_jobs_live.mjs`: **27/27 checks**, 0 lỗi.
- **Ảnh nghiệm thu v4.2.2** `/tmp/verify_3/`:
  - `01-draw-compact.png` — Draw.io Focus Mode auto-fit **78%**, 4 zone gọn, nhãn tên chính đậm, không `Team-*`/mô tả thừa, thư viện 25 mẫu vẫn đủ.
  - `02-topology-compact.png` — TopologyView compact: node 1 dòng tên đậm, badge rủi ro/cờ nguy hiểm gọn, cylinder/bevel cân xứng, edge risk badge căn giữa.
  - `03-findings-aligned.png` — Findings: cột Đội ngũ 1 dòng không badge owner, trạng thái tiếng Việt (`Đã lọc VEX`), cột JIRA ẩn khi trống, toàn bộ ô căn giữa.

## 17. Nhịp v4.2.3 — Precision Diagram Typography/Centering & Architecture YAML Auto-Generation

> Giữ nguyên 100% logic nghiệp vụ, RBAC 4 vai trò, 14/14 RLS, air-gapped 0 thư viện ngoài, Flat Slate + Blue. Chỉ chỉnh typography/căn giữa sơ đồ, bổ sung luồng Architecture YAML và cập nhật thư viện Draw.io offline.

### 17.1 TopologyView — căn giữa hình học & tỷ lệ chữ-khung

- **Metrics/typography** (`frontend/src/lib/diagram/themeTokens.ts`): `COL_W 192`, `ZONE_GAP 168` (Draw.io/simulation), `VISUAL_METRICS.ZONE_GAP 208` cho TopologyView thường để nhãn luồng dài (`https · PUBLIC_AUTH_ENDPOINT`) hiện đủ không ellipsis, `NODE_W 184`, `NODE_H 56`, `CYLINDER_H 68`, `DRAWIO_ROW_GAP 22`, `LABEL_RESERVE 34`; `nodeName 15.5px / 700`, `nodeSub 12.5px / 500`, `nodeBadge 9px / 600`, `nodeMeta 10.5px / 500`; `safeInsetsFor("cylinder")` top `RIM_H + 8`, bottom `14`, trái/phải `12` để chữ nằm giữa thân trụ dưới nắp elip.
- **Node sizing** (`frontend/src/lib/diagram/nodeSizing.ts`): tính chiều cao node theo nội dung thực (node thường 1 dòng ~56px, node có badge ~72–78px, cylinder ~68–74px); `TopologyView.tsx` truyền `topologyNodeHeights` xuống layout; `layout.ts` nhận `LayoutOptions.nodeHeights`, Draw.io cell height dùng `minHeight`, row height cộng `LABEL_RESERVE` + phần People.
- **TopologyNode** (`frontend/src/components/diagram/TopologyNode.tsx`): toàn bộ nội dung `items-center justify-center text-center`; badge row `justify-center gap 5px`; meta row chỉ render khi có dữ liệu; cylinder dùng `safeInsets` để tên/badge không đè nắp; giữ nguyên testids `topology-node-*`, `topology-node-finding-*`, `topology-node-flag-*`, `topology-node-lifecycle-*`, `topology-node-risk-*`; không cắt nhãn luồng/edge risk badge.
- **Catalog/Draw.io style** (`catalog.ts`, `themeTokens.ts`): box `148×54`, cylinder `148×68`, icon `46–50×46–50` `aspect=fixed`; `DRAWIO_BOX_BASE`/`DRAWIO_BOX_BLUE` `fontSize=15;fontStyle=1;align=center;verticalAlign=middle;whiteSpace=wrap;html=1`; `DRAWIO_CYLINDER_BASE` `shape=cylinder3;size=10;spacingTop=0;align=center;verticalAlign=middle`; `DRAWIO_NET_BASE`/`DRAWIO_K8S_BASE` nhãn ngoài `verticalLabelPosition=bottom;verticalAlign=top;align=center;spacingTop=2;spacing=0;labelBackgroundColor=none` bám sát đáy icon ≤6px; `draftXml.ts` label tên chính 15px, phụ 12.5px, meta 11px.

### 17.2 Draw.io — đóng panel phải mặc định, chữ to căn giữa, cylinder đúng tâm

- **Embed params** (`backend/app/adapters/diagram_drawio.py`, `frontend/src/lib/drawio.ts`): `DRAWIO_EMBED_PARAMS` thêm `&format=0`; cập nhật expected URL ở `test_ports_contract.py`, `test_airgap_compose.py`, `test_rbac_negative.py`, `frontend/src/lib/drawio.test.ts`.
- **Đóng panel phải** (`frontend/src/components/DrawioEmbed.tsx`): `format=0` một mình không đủ vì Draw.io `windowResized` tự mở panel khi iframe rộng; thêm `closeFormatPanel()` kiểm tra DOM `.geFormatContainer` width > 10 rồi post `{ action: "invokeAction", actionName: "format" }`; `postFit` gọi close + fit lại; người dùng vẫn mở lại panel bằng nút Format của Draw.io. Live Focus Mode: panel width 1px (đóng), auto-fit **92%**, DATA hiện đủ 100%.
- **Thư viện offline** (`deploy/drawio/sac-threat-modeling.xml`): cập nhật đủ **25 entries** theo style mới (fontSize 15, căn giữa, box 148×54, cylinder 148×68 `size=10;spacingTop=0`, nhãn ngoài bám sát icon, People/Actor giữ label dưới); outer `<mxlibrary>` giữ XML escaping (`&lt;`, `&gt;`, `&amp;`) để Draw.io parse được; live xác nhận 25/25 mẫu render.

### 17.3 Architecture YAML — backend API

- **Schema** (`backend/app/schemas/architecture_yaml.py`): `version: "1"`; `assets[]` tối đa 500 gồm `asset_key` (`^[a-z0-9-]+$`), `name` optional, `zone` `EXTERNAL|DMZ|APP|DATA`, `component_type` 21 loại + alias phổ biến, `owner_team`, `lifecycle` `ACTIVE|PENDING_DECOMMISSION|OBSOLETE`, `privilege_tier` + `actor_label` chỉ cho `people_actor` (mặc định `STANDARD_USER`), `exposure_flags` tối đa 50 cờ boolean (cấm `_flag_sources`), `selectors` tối đa 100 khóa; `flows[]` tối đa 2000 gồm `source`, `target`, `protocol`, `port` 1–65535, `auth_mode` (`JWT|MTLS|API_KEY|OAUTH2|PUBLIC_AUTH_ENDPOINT|WEBHOOK_SIGNATURE|NONE`), `data_classification` (`PII|FINANCIAL_TX|AUTH_TOKEN|PUBLIC|INTERNAL`), `verified` bool/`VERIFIED_TRUE`/`VERIFIED_FALSE`/`UNKNOWN`, `op_type`, `has_object_id_param`; chặn trùng `asset_key`/`flow_key`.
- **Parse an toàn** (`backend/app/services/architecture_yaml_service.py`): trần **2MB**, UTF-8, `_BoundedSafeLoader` kế thừa `yaml.SafeLoader` giới hạn alias 20 / node 5000 / depth 40 + chặn duplicate key + tag lạ/YAML bomb; lỗi Pydantic trả 422 kèm vị trí; `ArchitectureYamlTooLarge` → 413.
- **Import** `POST /projects/{pid}/architecture/import-yaml` (`backend/app/api/routes/architecture_yaml.py`): nhận multipart `file`/`yaml`/`files` (đuôi `.yaml`/`.yml`) hoặc body YAML; `mode=merge` (mặc định, idempotent upsert theo `asset_key`/`flow_key`, giữ selector/flag nguồn cũ, cờ mới đánh dấu `_flag_sources=MANUAL` nếu chưa `VERIFIED_INGEST`) hoặc `mode=replace` (xóa sạch flows/assets của dự án rồi nạp mới); kiểm tra flow tham chiếu asset tồn tại; tự sinh `diagram_xml` chuẩn mới qua `architecture_diagram.py`; audit `architecture.yaml_imported` (chỉ metadata đếm/mode/filename, không lưu raw YAML); trả `mode`, `assets_created`, `assets_updated`, `flows_created`, `flows_updated`, `assets_total`, `flows_total`, `diagram_xml`.
- **Export/Template**: `GET /projects/{pid}/architecture/export-yaml` trả `application/yaml` sạch từ registry (không lộ `_flag_sources`, `tenant_id`, selector nhạy cảm/ghi chú); `GET /projects/{pid}/architecture/template-yaml` trả mẫu đủ 4 Zone (`people-customer`, `waf-edge`, `svc-payment-gw`, `db-core`) + 3 flow.
- **RBAC/RLS**: import dùng `require_roles(*WRITE_ROLES)` (VA_LEAD/VA_ENGINEER), export/template dùng `READ_ROLES`; `get_scoped_project` + `get_db` áp RLS; DEV_INFRA/PLATFORM_ADMIN bị chặn ghi/không thấy dự án ngoài phạm vi.

### 17.4 Architecture YAML — frontend UI

- **API/types**: `ArchitectureYamlImportResult` trong `lib/types.ts`; `useDiagramCanvas.ts` thêm `handleImportYaml(file, mode)` (FormData multipart, không set Content-Type thủ công), `handleExportYaml()` và `handleTemplateYaml()` (tải blob qua `downloadBlob`), sau import thành công nạp `diagram_xml` mới vào Draw.io (auto-fit) và đồng bộ `Xem trực quan`/`Mô phỏng`.
- **Menu/Inspector**: `StudioMoreMenu.tsx` (cả normal và Focus Mode) + block gọn trong tab `Nạp K8s / VA` của `InspectorIngestTab.tsx` có `Nạp Architecture YAML` (`studio-more-import-yaml`), `Xuất Architecture YAML` (`studio-more-export-yaml`), `Tải mẫu YAML` (`studio-more-template-yaml`).
- **Modal** `frontend/src/components/diagram/YamlImportModal.tsx`: chọn file `.yaml/.yml`, chọn `merge`/`replace`, validate phía client, trạng thái busy/lỗi; thành công đóng modal + toast gọn `Đã nạp YAML — X assets, Y flows`; `DiagramStudio.tsx` nối modal với `handleImportYaml`.

### 17.5 Kiểm thử v4.2.3

- **Backend**: `cd backend && ../.venv/bin/python -m pytest -q` → **916 passed, 1 warning** (910 v4.2.2 + 6 test mới `backend/tests/test_architecture_yaml.py`: import tạo assets/people/flows + diagram sạch + audit; export roundtrip sang dự án mới; merge idempotent + replace xóa registry thừa; validation bad zone/flow endpoint/YAML độc hại/oversize/duplicate key; RBAC/RLS; template 4 Zone import sạch).
- **Frontend**: `cd frontend && npm run build && npm test -- --run` → build sạch, **28 files / 135 tests passed** (132 v4.2.2 + 3 test mới: `VisualTopology.test.tsx` căn giữa/font >=15.5px, `diagramDraft.test.ts` font/cylinder/nhãn ngoài bám sát, `DiagramStudio.test.tsx` luồng Import/Export/Template YAML; cập nhật `drawio.test.ts`, `InspectorIngestTab.test.tsx`).
- **Live Chromium**:
  - `scripts/verify_3_live.mjs`: **74/74 checks**, 0 console/page/CSP/external/failed/HTTP lỗi; check mới `drawio_focus_format_panel_closed_and_data_visible` (panel phải đóng width 1px, zoom 92%, DATA hiện đủ), `visual_topology_centered_content` (`|dx|<=4px`, `|dy|<=6px`, font >=15.5px, cylinder đúng tâm, không tràn/cắt), `architecture_yaml_template_import_clean_diagram` (tải template → nạp UI → toast `Đã nạp YAML — 4 assets, 3 flows` → Draw.io đủ 4 Zone/4 node/3 flow → export 200 sạch → audit → Xem trực quan 4 node/4 zone/3 label, People `Khách hàng`/`Người dùng thường`, không `Team-`/`ACTIVE`); cập nhật draft geometry/typography (`databaseSpacing spacingTop=0/size=10`, `shapeTypography fontSize=15/align=center/verticalAlign=middle`, `labelBelow spacingTop=2/spacing=0/labelBackgroundColor=none`, `compactLabels font-size:15px`, `drawio_compact_zoom 85..100`).
  - `scripts/verify_4_live.mjs`: **36/36 checks**, 0 lỗi; cập nhật `people_node_compact_title` font >=15.5px.
  - `scripts/verify_ingest_jobs_live.mjs`: **27/27 checks**, 0 lỗi.
- **Ảnh nghiệm thu v4.2.3** `/tmp/verify_3/`:
  - `01-draw-centered.png` — Draw.io Focus Mode zoom 92%, panel phải `Diagram | Style` đóng mặc định, chữ shape 15px căn giữa, cylinder đúng tâm, nhãn ngoài bám sát icon, DATA hiện đủ, thư viện 25 mẫu vẫn đủ.
  - `02-topology-centered.png` — TopologyView căn giữa hình học, tiêu đề 15.5px, badge row căn giữa, cylinder DATA đúng tâm thân trụ, không cắt nhãn luồng.
  - `03-yaml-import-result.png` — Kết quả nạp `architecture-template.yaml`: toast `Đã nạp YAML — 4 assets, 3 flows`, Xem trực quan sạch 4 Zone/4 node/3 flow, People `Khách hàng`/`Người dùng thường`.
