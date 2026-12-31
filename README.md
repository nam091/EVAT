<p align="left">
  <img src="frontend/public/evat-logo.png" alt="EVAT" width="88" />
</p>

# EVAT — Evidence-based Vulnerability Assessment & Threat modeling

Nền tảng **đánh giá lỗ hổng và mô hình hóa mối đe dọa dựa trên bằng chứng** theo định hướng **VA-First**, phiên bản **v2.3.3**. EVAT gom dữ liệu quét lỗ hổng (Nessus), Kubernetes, cấu hình mạng doanh nghiệp (YAML/JSON, Cisco ASA/IOS, FortiGate, Palo Alto), Active Directory (BloodHound) và kiểm tra cấu hình máy chủ (Nessus Compliance, HardeningKitty, Lynis) vào **một đồ thị hợp nhất**, trình bày sơ đồ DFD gọn theo vùng/khối thành phần, ánh xạ STRIDE 2 lớp, xác minh bằng chứng với ma trận rủi ro tồn dư tất định, mô phỏng đường tấn công xuyên miền, What-If không lưu CSDL, ánh xạ tham chiếu TCVN 11930:2017 và theo dõi retest.

- **100% air-gapped**: không CDN, không font ngoài, không worker ngoài, không `eval`; Inter và `elkjs` được bundle offline trong build.
- **Zero-AI Core**: mọi phân tích phơi nhiễm, STRIDE, đường tấn công, What-If và rủi ro tồn dư đều chạy bằng luật tất định. AI Advisory mặc định tắt và mọi gợi ý luôn gắn `UNVERIFIED`.
- **Multi-tenant + RLS**: `ENABLE + FORCE ROW LEVEL SECURITY` trên **10/10 bảng dữ liệu dự án** và bảng `knowledge_overrides`; khóa append-only chỉ bật với dự án `FINALIZED`.
- **Giao diện tiếng Việt**, theme **Flat Slate + Blue** (Light/Dark), thời gian `UTC+7`, toast góc dưới bên phải, không hiển thị UUID thô.
- **Đúng phạm vi v2.3.3**: không Attack Tree, không lưu kịch bản What-If vào CSDL, không xuất Word `.docx`, Manual Override chỉ gồm 3 thao tác (Crown Jewel, Trust Boundary/Zone, Merge nodes).
- **DFD 2 tầng + Trust Boundary + ELK Web Worker**: Level 0 có khung nét đứt Trust Boundary, khối phức hợp viền kép và nhãn cạnh gộp theo cặp node (bám cạnh, không đè khung/node/nhãn khác, giữ khoảng trống tối thiểu **10px** so với viền nét đứt); Trust Boundary chỉ chứa đúng 1 khối phức hợp trùng tên (demo: `CORP.EVAT.LOCAL`, `app`) được tích hợp đường biên nét đứt + nhãn `TRUST BOUNDARY` trực tiếp trên khối, không lồng thêm khung trùng tên; CỔNG BIÊN dedupe theo node/cụm đích (gộp hai chiều, nhiều luồng một pill `×N`); Level 1 có breadcrumb; Focus Crown Jewel/Trust Boundary trong `Lọc ▾`; ELK chạy trong Web Worker (CSP `worker-src 'self' blob:`) và fallback đồng bộ khi không có Worker.
- **DFD Spotlight & độ dễ đọc (v2.3.2)**: hover/click **ghim (pin)** một cạnh hoặc node trên cả Level 0 và Level 1 — cạnh/cụm cạnh liên quan sáng xanh `#2563EB` (Dark `#60A5FA`), dày `2.5px`, nổi viền 2 node đầu–cuối (hoặc node + node lân cận khi hover node), đường/nhãn không liên quan mờ `0.15` chuyển mượt `150ms` (tôn trọng `prefers-reduced-motion`), lớp Spotlight nằm trên node và dưới nhãn; click nền trống hoặc `Esc` nhả ghim. Dây mặc định chuyển sang trung tính `#94A3B8` (nội vùng) / `#64748B` (cắt biên, Dark `#64748B`), thêm **casing cầu vượt `4.5px`** cùng màu nền (`#F8FAFC` Light, `#0F172A` Dark, `#FFFFFF` khi xuất báo cáo) dưới mỗi dây `1.5px`; Attack Path giữ đỏ `#DC2626`; legend khớp màu thực tế. Bộ định tuyến nới `elk.spacing.edgeEdge=20`, `elk.spacing.edgeNode=18`, `COL_GAP=72`, `ROW_GAP=56`, lưới làn `18px` + phạt tái sử dụng để tách các đường song song (demo `laneOverlaps=0`); xuất báo cáo tự làm sạch Spotlight, bỏ hit-path trong suốt và dùng casing trắng.
- **Sidebar (v2.3.1)**: active indicator đo vị trí thực tế bằng ref + `ResizeObserver` (không công thức hardcode), khớp tâm dọc từng tab với sai số < 1px; nền sidebar tách lớp `bg-slate-50/90` / `dark:bg-slate-950`; thẻ chọn dự án gọn có chấm trạng thái + chevron; 3 nhóm menu `DỮ LIỆU & MÔ HÌNH` / `ĐÁNH GIÁ & BÁO CÁO` / `HỆ THỐNG` (v2.3.3 thêm mục Cài đặt) kèm badge số đường tấn công và số phát hiện chưa xác minh; thu gọn icon rail `240px ↔ 64px` lưu `localStorage`, tooltip hover, badge chấm, canvas DFD tự mở rộng; footer chỉ còn username + 1 nhãn vai trò, theme/logout là 2 icon button có tooltip.
- **Xuất báo cáo sạch**: PNG 2x/3x nền trắng `#ffffff`, SVG nền trắng chuẩn báo cáo từ dropdown `Xuất dữ liệu` (v2.3.3 bỏ trùng lặp khỏi menu `⋯`), tên tệp đúng góc nhìn hiện tại (`evat-dfd-level0`, `evat-dfd-attack-path`, `evat-dfd-focus-*`, `evat-dfd-chi-tiet-*`, `evat-dfd-level1`).
- **Portable bundle `.evat.zip`**: xuất/nhập toàn bộ dự án (metadata, nodes, edges, findings, verifications, manual overrides, STRIDE, snapshots, evidences) kèm `manifest.json` SHA-256 từng tệp; import chống zip-bomb/path traversal/lệch SHA (422), luôn tạo dự án mới `DRAFT` cùng tenant, không ghi đè.
- **Excel Retest Diff + round-trip xác minh**: xuất Retest Diff 5 sheet (hỗ trợ snapshot-to-snapshot qua `current_id`); cột ẩn `finding_ref_id` cuối sheet `Bảng 3 lớp` để nhập lại trạng thái xác minh bằng Excel theo giao dịch tất cả hoặc không (422 báo rõ số dòng lỗi, 1 audit log).
- **Giao diện tinh gọn + chuyển động nhẹ**: cắt subtitle/giải thích thừa, layout `max-w-[1360px] mx-auto px-6 py-5`, gap-4/card đồng đều; `AnimatedNumber`, `SegmentedControl`, sidebar indicator trượt/popover dự án/theme micro-rotation, transition 180ms; dash động chậm chỉ cho Attack Path và What-If đã triệt tiêu; tôn trọng `prefers-reduced-motion`.
- **Hoàn thiện UI & Cài đặt (v2.3.3)**: theo phản hồi trực tiếp — Login còn 1 card phẳng gọn căn giữa trên nền blueprint lưới + sơ đồ đường biên tĩnh, hiệu ứng xuất hiện lần lượt logo → tiêu đề → từng ô nhập → nút → tài khoản demo → footer (tôn trọng `prefers-reduced-motion`); danh sách dự án chuyển card full-width cân đối; form/override/drawer cắt chữ giải thích thừa và căn input/select/button cùng chiều cao 36px (sm 32px); menu `⋯` của DFD chỉ còn Làm mới/Cảnh báo sơ đồ/Xem JSON/Đặt lại bố cục, export chỉ nằm trong `Xuất dữ liệu` và đứng trước `⋯` ở Xác minh; chuyển động toàn ứng dụng: nền blueprint tự vẽ + node pop + logo bật vào + từng ô nhập/nút/demo/footer xuất hiện so le ở Login, chuyển trang `page-enter` phát lại theo route, danh sách card/tile/row stagger, sidebar indicator spring + icon pop, button/card/menu/drawer/toast có phản hồi lực, số liệu `easeOutExpo` và progress bar có một nhịp sheen; tôn trọng `prefers-reduced-motion`; menu mobile có nền đặc không phủ chồng nội dung và cho phép pinch zoom 2 ngón (`user-scalable=yes`, `maximum-scale=5`); thêm mục **Cài đặt** (nhóm Sidebar `HỆ THỐNG`) với 3 tab **Provider AI / Prompt AI / Giao diện**, lưu cấu hình AI Advisory vào `app_settings` (không migration), API key được che, RBAC `VA_LEAD`/`PLATFORM_ADMIN` được sửa còn `VA_ENGINEER`/`DEV_INFRA` chỉ đọc; vẫn 100% air-gapped, AI Advisory mặc định tắt và output luôn `UNVERIFIED`.
- **Exploitable Pivot + Remediation Planner**: chỉ node trung gian có finding HIGH/CRITICAL tồn dư hoặc cờ cấu trúc mới là bàn đạp (MEDIUM TLS 1.0 không còn là pivot); lộ trình tối ưu tất định tối đa 5 bước, không sinh `BLOCK_NODE` lên Firewall/Domain/Crown Jewel.
- **Schema `evat.arch.v1`**: kiểm tra JSON Schema Draft 2020-12 + semantic, trả `422 ARCHITECTURE_SCHEMA_INVALID` kèm `details[{path,message}]`; dữ liệu `AI_EXTRACTED`/`DIAGRAM_IMPORTED` bắt buộc flow `INFERRED` (trừ `MANUAL_VERIFIED`) và sinh cảnh báo xác nhận thực tế; vẫn tương thích YAML `nodes`/`edges` cũ.

Tài liệu chi tiết: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/API.md](docs/API.md)

---

## 1. Tính năng theo 5 menu nghiệp vụ + Quản trị + Cài đặt

| Menu | Chức năng chính |
| --- | --- |
| **Dự án & Nạp dữ liệu** | Quản lý dự án (`DRAFT / ACTIVE / TEST / FINALIZED`); menu `⋯` có **Nhập bundle `.evat.zip`** và từng dự án có **Xuất bundle**; nạp 6 nguồn: `.nessus`, Kubernetes (`LIVE_SNAPSHOT` / `STATIC_MANIFEST`), Network (YAML/JSON và cấu hình Cisco ASA/IOS, FortiGate `.conf`, Palo Alto `.xml`), AD (BloodHound JSON), Host Audit (Nessus Compliance `.nessus` / HardeningKitty JSON / Lynis CSV), Architecture (`evat.arch.v1` YAML/JSON hoặc YAML `nodes`/`edges` cũ). Nút **Tải mẫu & Prompt trích xuất từ ảnh** tải YAML mẫu và sao chép prompt cấm AI bịa IP/port/TLS/Auth. Chặn Helm thô `{{ ... }}`, file rỗng, YAML/JSON lỗi, zip-bomb/path traversal bằng `422`; sanitizer che `[REDACTED]` cho `Secret.data/stringData`, mật khẩu, token, API key. Upload bằng chứng đính kèm (ảnh/log/JSON/CSV/PDF tối đa 10 MB, kiểm tra magic bytes, lưu local + SHA-256). Xóa sạch dự án `DRAFT/TEST` (0 bản ghi còn lại, 0 tệp bằng chứng mồ côi). |
| **Sơ đồ DFD** | Một canvas duy nhất với đúng 3 chế độ (SegmentedControl trượt): `Tổng quan` / `Attack Path` / `Thu gọn`; bật/tắt lớp `Mạng`, `App/K8s`, `AD` trong popover `Lọc ▾`. **DFD 2 tầng**: Level 0 có **khung nét đứt Trust Boundary** (10 khung demo), khối phức hợp viền kép hiển thị số thành phần/số đường tấn công; nhãn cạnh song song cùng cặp node được gộp thành 1 nhãn (` · `, ` ×N`) bám sát cạnh (max displacement 84, không đè node/nhãn/khung); nhấp đúp khối mở Level 1 có breadcrumb `Tổng quan / <Tên phân hệ>` và **CỔNG BIÊN dedupe theo node/cụm đích** (gộp hai chiều, nhiều luồng một pill `×N`). **Focus** Crown Jewel/Trust Boundary giữ nhánh đường tấn công + hàng xóm 1-hop + cùng zone, kèm pill `Đang lọc: … (x/y khối) ×`. ELK layout chạy trong Web Worker; giữ Outlier Breakout, Subdiagram, luồng `Quan sát` / `Suy luận [Inferred]`, ngăn xác minh + bằng chứng tại chỗ, Diagram Lint. **Xuất báo cáo**: PNG 2x/3x nền trắng, SVG nền trắng chuẩn báo cáo và Draw.io/JSON đúng góc nhìn hiện tại từ dropdown `Xuất dữ liệu`; menu `⋯` chỉ còn Làm mới, Cảnh báo sơ đồ, Xem JSON dữ liệu, Đặt lại bố cục. **What-If** không lưu CSDL (6 loại hành động gồm `PATCH_NODE_EXPLOITS`), overlay nét đứt xanh động chậm, xuất JSON phía client; **Remediation Planner** đề xuất lộ trình tối ưu tất định tối đa 5 bước (tối ưu `paths_eliminated / effort_weight`) và áp vào mô phỏng. **Manual Override** đúng 3 thao tác trong accordion đóng mặc định: Crown Jewel, Trust Boundary/Zone, Merge 2 node. |
| **Rủi ro & STRIDE** | Ma trận STRIDE-per-element cho khối thành phần + STRIDE-per-interaction cho luồng cắt biên; mapper 3 tầng offline `CVE → CWE → STRIDE`; badge lớp `Mạng`/`App/K8s`/`AD` trên từng dòng; guided prompts cho ô trống; ghi chú thủ công có kết luận (`Cần kiểm tra thêm`, `Đã có kiểm soát`, `Chấp nhận rủi ro`, `Không áp dụng`) và bằng chứng đính kèm; AI Advisory tùy chọn mặc định tắt. |
| **Xác minh & Tồn dư** | 5 trạng thái chuẩn `UNVERIFIED`, `CONFIRMED`, `MITIGATED_BY_CONTROL`, `FALSE_POSITIVE`, `NOT_APPLICABLE`; bắt buộc `evidence_note` (và loại kiểm soát bù khi giảm thiểu); ma trận hạ bậc siết chặt; `original_severity` luôn lấy từ DB; `lateral_movement_warning` được tính lại từ structured flags khi tạo/sửa; feedback loop chạy lại mô phỏng đường tấn công ngay sau khi lưu; **xác minh hàng loạt** (all-or-nothing) cùng trạng thái/kiểm soát/ghi chú; đính kèm bằng chứng ảnh/log; lọc theo miền (kể cả `HOST_AUDIT`); xuất dữ liệu qua dropdown `Xuất dữ liệu` (đứng trước menu `⋯`) và **nhập lại Excel xác minh** (sheet `Bảng 3 lớp`, cột ẩn `finding_ref_id`, cập nhật theo giao dịch, 422 báo rõ dòng lỗi) từ menu `⋯`; xuất **Retest Diff `.xlsx`** 5 sheet. |
| **Tổng quan & Retest** | KPI 3 lớp (rủi ro gốc → trạng thái xác minh → rủi ro tồn dư) với số động nhẹ, đường tấn công tới Crown Jewel, top Choke Points theo Exposure Reduction; **ánh xạ tham chiếu TCVN 11930:2017** (4 nhóm yêu cầu, 5 cấp độ, luôn kèm nhãn **“Ánh xạ tham chiếu kỹ thuật (sơ bộ)”**, trạng thái `Chưa có phát hiện / Cần rà soát / Cần ưu tiên`, không hiển thị `% tuân thủ TCVN 11930`); snapshot baseline/retest; chọn **baseline và mốc đối chiếu** (trạng thái hiện tại hoặc snapshot khác); diff `Fixed / Still Open / New` và đường tấn công bị chặn; dropdown `Xuất dữ liệu` gồm Excel `.xlsx` (5 sheet), **Retest Diff `.xlsx` (5 sheet)**, JSON chuẩn hóa và Draw.io. |
| **Quản trị** | Quản lý người dùng & RBAC 4 vai trò, Audit Log toàn hệ thống, bật/tắt feature flags (`EVAT_ENABLE_CLOUD_IAC`, `EVAT_ENABLE_AI_ADVISORY`), sức khỏe hệ thống (DB, **10/10 bảng FORCE RLS**, phiên bản `2.3.3`, cờ máy chủ), cập nhật kho tri thức nội bộ `CVE → CWE` dạng JSON (tối đa 2 MB / 5000 bản ghi, lưu theo tenant trong `knowledge_overrides`, có audit và khôi phục mặc định). `PLATFORM_ADMIN` nhận `403` khi truy cập dữ liệu dự án. |

| **Cài đặt** | Mọi vai trò đã đăng nhập mở được `/settings` (nhóm Sidebar `HỆ THỐNG`); 3 tab **Provider AI** (nhà cung cấp, model, endpoint nội bộ, API key che, timeout/temperature/max tokens, bật/tắt AI Advisory), **Prompt AI** (mẫu prompt có biến `{component}`, `{kind}`, `{trust_boundary}`, `{category}`, `{guided_prompts}`, `{evidence}`, khôi phục mặc định) và **Giao diện** (Sáng/Tối, phiên bản/vai trò/tenant). `VA_LEAD`/`PLATFORM_ADMIN` được sửa; `VA_ENGINEER`/`DEV_INFRA` chỉ đọc. API key không trả ra client (chỉ `api_key_configured`), lưu trong `app_settings` (`ai_config`), audit `settings.ai_updated`. |

### RBAC 4 vai trò (giữ nguyên, không thêm/đổi tên)

| Vai trò | Quyền |
| --- | --- |
| `VA_LEAD` | Đọc/ghi dữ liệu dự án, nạp dữ liệu, xác minh bằng chứng, quản lý trạng thái dự án, xem audit dự án. |
| `VA_ENGINEER` | Đọc/ghi dữ liệu dự án, nạp dữ liệu, xác minh bằng chứng, xem audit dự án. |
| `DEV_INFRA` | Chỉ đọc dữ liệu dự án; mọi thao tác ghi trả `403 READ_ONLY_ROLE`. |
| `PLATFORM_ADMIN` | Quản trị người dùng, feature flags, audit toàn hệ thống, kho tri thức; **không truy cập dữ liệu dự án** (`403 PLATFORM_ADMIN_NO_PROJECT_ACCESS`). |

---

## 2. Kiến trúc

```mermaid
flowchart LR
  subgraph Client["Trình duyệt (air-gapped)"]
    UI["React + TypeScript + Vite<br/>Tailwind · Zustand · elkjs bundled<br/>features: what-if · evidence · graph-override · bulk-verify · tcvn · export"]
  end
  subgraph Edge["Nginx (Docker) / FastAPI static (local)"]
    NG["SPA + CSP + proxy /api"]
  end
  subgraph API["FastAPI v2.3.3"]
    AUTH["Auth JWT + RBAC 4 vai trò"]
    ING["Ingestors Registry<br/>Nessus · K8s · Network package (Cisco/FortiGate/Palo Alto) · AD · Host Audit · Architecture"]
    ENG["Deterministic Engines<br/>Entity Resolution · ACL/LPM · Clustering · DFD Overview<br/>Attack Simulator (Exploitable Pivot) · STRIDE Mapper · Residual Matrix<br/>What-If in-memory · Remediation Planner · TCVN Mapper"]
    SVC["Services + Exporters<br/>Evidence · Graph Override · Bulk Verification · Knowledge<br/>Bundle .evat.zip · Excel Import/Retest Diff · JSON · Excel 5 sheet · Draw.io · Audit"]
  end
  subgraph DB["PostgreSQL 16"]
    PG[("JSONB + Alembic 0001→0002<br/>10/10 bảng dự án FORCE RLS<br/>knowledge_overrides RLS · append-only FINALIZED")]
  end
  UI -->|"/api/v1"| NG --> AUTH & ING & SVC
  ING --> ENG --> SVC --> PG
  AUTH --> PG
```

- **Backend**: Python 3.12, FastAPI 0.115, SQLAlchemy 2, Alembic, Pydantic v2, `lxml`, `defusedxml`, `PyYAML`, `jsonschema`, `openpyxl`. Cấu trúc module hóa: `ingestors/registry.py` + `ingestors/network/` (common, structured, csv_rules, cisco, fortigate, paloalto, builder) + `host_audit.py`; engine thuần `attack_simulator.py` (Exploitable Pivot), `remediation_planner.py`, `dfd_overview.py`, `what_if.py`, `tcvn_mapper.py`; schema/mẫu/prompt `app/knowledge/evat-arch-v1.*`; service/route riêng cho evidences, graph override, what-if/remediation-plan, architecture sample/prompt, knowledge, bulk verification, TCVN, `bundle_service.py` (`.evat.zip`), `excel_import_service.py` (round-trip xác minh), `snapshot_service.py` (retest snapshot-to-snapshot) và `services/exporters/` (context, json_exporter, excel_exporter, retest_excel_exporter, drawio_exporter).
- **Frontend**: React 18, TypeScript 5.7, Vite 6, TailwindCSS 4, Zustand 5, `elkjs` 0.9.3 (bundled offline, chạy trong Web Worker `lib/diagram/elkWorker.ts`), `@fontsource-variable/inter` (bundle offline), `lucide-react`. Các tính năng được tách thành module `frontend/src/features/{what-if,evidence,graph-override,bulk-verify,tcvn,export}`; `components/ui/motion.tsx` cung cấp `AnimatedNumber` và `SegmentedControl` thuần React/CSS; `components/layout/Sidebar.tsx` tách riêng với indicator trượt, popover dự án và theme micro-rotation; DFD 2 tầng/Focus/Level 0 ở `pages/DiagramPage.tsx`; các page chỉ compose.
- **Database**: PostgreSQL 16 với `JSONB`, migration `0001_initial_evat_core.py` → `0002_evat_v21_big_update.py`; role runtime `evat_app` (`NOSUPERUSER NOBYPASSRLS`) tách khỏi role migration/owner `evat_owner`. Bảng mới `evidence_attachments`; cột mới `graph_nodes.layers`, `manual_overrides`, `merged_from_keys`; bảng `knowledge_overrides`. **Không có bảng/API/UI lưu What-If** và **không có bảng Attack Tree**.
- **Bảo mật**: JWT HS256, mật khẩu băm scrypt, CSP nghiêm (`script-src 'self'`), security headers, CORS giới hạn, upload giới hạn kích thước/zip-bomb, kiểm tra magic bytes bằng chứng, audit log mọi hành động quan trọng.

Chi tiết thuật toán, mô hình dữ liệu, Fix 1–5 và quyết định thiết kế: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## 3. Cài đặt nhanh

### 3.1. Docker Compose (khuyến nghị — đúng mô hình air-gapped)

```bash
cp .env.example .env
# Đổi EVAT_JWT_SECRET, POSTGRES_OWNER_PASSWORD, EVAT_APP_DB_PASSWORD trong .env
docker compose up -d --build
```

Mở `http://localhost:8080` (đổi `EVAT_HTTP_PORT` nếu cần). Kiến trúc container:

- `postgres` (`postgres:16-alpine`, chỉ nội bộ mạng Docker, volume `evat_pgdata`, script `deploy/postgres/init/01_app_role.sh` tạo role `evat_app` hạn chế quyền).
- `backend` (FastAPI + Alembic, chạy bằng user không phải root `evat` UID 10001, healthcheck `/api/v1/health`, volume `evat_evidence` gắn tại `${EVAT_EVIDENCE_DIR:-/data/evidences}` và thư mục đã được `chown` cho user runtime).
- `frontend` (Nginx phục vụ SPA đã build + proxy `/api` → backend, CSP và security headers).

**Triển khai air-gapped thật**: build image trên máy có registry/npm/pip (hoặc dùng internal registry), sau đó `docker save` → chuyển media → `docker load` trên mạng cách ly. Runtime không gọi bất kỳ tài nguyên ngoài nào. Chi tiết xem mục 9.

### 3.2. Chạy local (phát triển)

Yêu cầu: Python 3.12, Node.js 22, PostgreSQL 16 (hoặc Docker).

```bash
# 1) PostgreSQL 16 + role evat_app
docker run -d --name evat-postgres -p 55432:5432 \
  -e POSTGRES_USER=evat_owner -e POSTGRES_PASSWORD=evat_owner_pwd -e POSTGRES_DB=evat \
  -e EVAT_APP_DB_PASSWORD=evat_app_pwd \
  -v "$PWD/deploy/postgres/init:/docker-entrypoint-initdb.d:ro" \
  postgres:16-alpine

# 2) Backend
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r backend/requirements-dev.txt
export EVAT_DATABASE_URL='postgresql+psycopg2://evat_app:evat_app_pwd@127.0.0.1:55432/evat'
export EVAT_MIGRATION_DATABASE_URL='postgresql+psycopg2://evat_owner:evat_owner_pwd@127.0.0.1:55432/evat'
export EVAT_EVIDENCE_DIR="$PWD/.evat-evidences"
(cd backend && uvicorn app.main:app --host 127.0.0.1 --port 8090)

# 3) Frontend dev (cửa sổ khác) — proxy /api sang 8090
cd frontend && npm ci && npm run dev   # http://127.0.0.1:5173

# Hoặc build SPA và để backend phục vụ cùng cổng 8090:
cd frontend && npm run build
cd backend && EVAT_SERVE_FRONTEND=true EVAT_APP_ENV=production \
  EVAT_EVIDENCE_DIR="$PWD/../.evat-evidences" \
  uvicorn app.main:app --host 127.0.0.1 --port 8090
```

Backend tự chạy `alembic upgrade head` (trừ khi `EVAT_AUTO_MIGRATE=false`) và seed 4 tài khoản demo khi `EVAT_SEED_DEMO_USERS=true`. Khi chạy local ngoài Docker, cần đặt `EVAT_EVIDENCE_DIR` tới thư mục ghi được (mặc định trong container là `/data/evidences`).

---

## 4. Tài khoản demo & dữ liệu mẫu

| Tên đăng nhập | Vai trò | Mật khẩu demo |
| --- | --- | --- |
| `lead` | `VA_LEAD` — Trưởng nhóm VA | `Evat@2026` |
| `engineer` | `VA_ENGINEER` — Kỹ sư VA | `Evat@2026` |
| `dev` | `DEV_INFRA` — Dev/Infra (chỉ đọc) | `Evat@2026` |
| `admin` | `PLATFORM_ADMIN` — Quản trị nền tảng | `Evat@2026` |

> Mật khẩu demo chỉ dùng cho môi trường thử nghiệm. Khi triển khai thật hãy đặt `EVAT_SEED_DEMO_USERS=false` (hoặc đổi `EVAT_DEMO_PASSWORD`) và đổi `EVAT_JWT_SECRET`.

Bộ dữ liệu mẫu trong [`samples/`](samples):

- `samples/nessus/scan.nessus` — kết quả quét lỗ hổng (12 phát hiện VA, 10 host).
- `samples/k8s/live_snapshot.json` — snapshot cluster K8s (20 phát hiện, 11 secret bị che).
- `samples/network/enterprise-network.yaml` — zone, thiết bị, rule ACL (2 phát hiện mạng).
- `samples/network/cisco-asa.conf`, `fortigate.conf`, `paloalto.xml` — cấu hình thiết bị mạng doanh nghiệp (parser Cisco/FortiGate/Palo Alto).
- `samples/ad/bloodhound.json` — người dùng, nhóm, máy trạm, domain controller (9 phát hiện AD).
- `samples/host_audit/hardeningkitty.json` (2 phát hiện), `nessus_compliance.nessus`, `lynis.csv` — kiểm tra cấu hình máy chủ.
- `samples/evidence/poc-sample.png` — ảnh bằng chứng mẫu (960×540).
- `samples/knowledge/cve_cwe_sample.json` — 2 bản ghi CVE / 4 CWE để thử cập nhật kho tri thức.

Tạo dự án demo `EVAT-DEMO` với đầy đủ baseline, 7 xác minh bằng chứng, bằng chứng ảnh cho finding + STRIDE, ghi chú STRIDE và retest (cần API đang chạy):

```bash
EVAT_API_URL=http://127.0.0.1:8090/api/v1 python scripts/seed_demo.py --reset
```

Kết quả seed v2.3.3 hiện tại: **45 phát hiện** (7 đã xác minh, độ phủ 15.6%), điểm rủi ro **145 → 134** (giảm 7.6%), 16 cảnh báo di chuyển ngang, **4 đường tấn công** hiện tại (baseline 4 → retest 4), **24 khối/26 luồng** (từ 33 node thô/37 cạnh thô), 4 Crown Jewel, 12 outlier, **Level 0: 12 khối / 2 khối phức hợp / 16 luồng**, STRIDE 63 ô tự động + 1 ô thủ công / 240 ô (26.2%), TCVN 11930: 4 nhóm yêu cầu đều `Cần ưu tiên` kèm disclaimer. Lộ trình tối ưu demo gồm 2 bước (chặn GenericAll `WEBADMIN → DOMAIN ADMINS` rồi vá toàn bộ lỗ hổng trên `web`), triệt tiêu 100% đường tấn công.

### Quy trình sử dụng mẫu

1. Đăng nhập `lead` → tạo dự án → nạp lần lượt các tệp mẫu ở menu **Dự án & Nạp dữ liệu** (gồm Host Audit và tùy chọn cấu hình thiết bị mạng).
2. Mở **Sơ đồ DFD**: xem `Tổng quan` (Level 0 có khung nét đứt Trust Boundary + khối phức hợp + nhãn cạnh gộp), `Attack Path`, `Thu gọn`; mở `Lọc ▾` để bật/tắt lớp hoặc Focus Crown Jewel/Trust Boundary; nhấp đúp khối phức hợp để mở Level 1 (breadcrumb + CỔNG BIÊN dedupe `×N`); bấm node/flow để xem phát hiện/xác minh + đính kèm bằng chứng; xác nhận/bỏ luồng `[Inferred]`; mở `What-If` để đề xuất lộ trình tối ưu, áp vào mô phỏng (không lưu CSDL), xem overlay nét đứt xanh và xuất JSON; mở accordion `Tùy chỉnh thủ công` cho Crown Jewel, Trust Boundary/Zone, Merge node; xuất PNG 2x/3x/SVG nền trắng đúng góc nhìn hiện tại từ dropdown `Xuất dữ liệu`.
3. Mở **Rủi ro & STRIDE**: xem ô tự động, guided prompts, ghi chú thủ công + bằng chứng; cấu hình AI Advisory trong **Cài đặt → Provider AI** (hoặc **Quản trị**) nếu có endpoint nội bộ.
4. Mở **Xác minh & Tồn dư**: lọc/tìm kiếm, xác minh hàng loạt, đính kèm bằng chứng ảnh/log, xem preview tồn dư và cảnh báo bypass di chuyển ngang.
5. Mở **Tổng quan & Retest**: xem KPI 3 lớp, thẻ TCVN 11930 kèm disclaimer, tạo snapshot baseline/retest, xem diff và xuất dữ liệu qua dropdown `Xuất dữ liệu` (`.xlsx`, JSON, Draw.io).

---

## 5. Kiểm thử & nghiệm thu

```bash
# Backend: 62 tests (unit + API + RLS 10 bảng + RBAC + blind rename SHA-256 + addendum v2.2.0 + v2.3.0/v2.3.1/v2.3.2/v2.3.3)
cd backend
EVAT_DATABASE_URL='postgresql+psycopg2://evat_app:evat_app_pwd@127.0.0.1:55432/evat_test' \
EVAT_MIGRATION_DATABASE_URL='postgresql+psycopg2://evat_owner:evat_owner_pwd@127.0.0.1:55432/evat_test' \
python -m pytest tests/ -q

# Frontend: typecheck + 8 vitest + build
cd frontend && npm run typecheck && npm run test && npm run build

# Anti-hardcode + zero-eval + air-gap scan
python3 scripts/anti_hardcode_scan.py

# Playwright live E2E: 143 checks (cần server đang chạy + Chromium của Playwright)
EVAT_BASE_URL=http://127.0.0.1:8090 \
EVAT_SHOT_DIR="$HOME/.capy/work/evat-shots-v233" \
EVAT_EVIDENCE_DIR="$HOME/.capy/work/evat-evidences" \
node scripts/verify_live.mjs
```

Kết quả nghiệm thu gần nhất (v2.3.3):

- **Backend**: `62 passed` — giữ toàn bộ bất biến v2.2.0 (RLS **10/10 bảng dự án** + `knowledge_overrides`, cô lập tenant, RBAC 4 vai trò, xóa sạch `DRAFT/TEST` 0 bản ghi/0 tệp, append-only `FINALIZED`, sanitizer, parser 6 nguồn, schema `evat.arch.v1`, Exploitable Pivot, Remediation Planner, What-If stateless, Manual Override, bulk verification, TCVN, knowledge override, Excel 5 sheet CF chỉ G/M, blind rename SHA-256) và bổ sung test v2.3.0: Level 0 `boundaries` + CỔNG BIÊN dedupe theo node đích; bundle `.evat.zip` round-trip đủ override/verification/STRIDE/snapshot/bằng chứng (cả bằng chứng gắn STRIDE), RBAC, tamper SHA 422, path traversal 422, xóa sạch 0 bản ghi/0 tệp; Retest Diff Excel snapshot-to-snapshot + live + alias + 404; round-trip Excel xác minh (cột ẩn `finding_ref_id`, 2 dòng cập nhật, audit 1 log, re-import no-op, 422 all-or-nothing, thiếu cột ẩn 422, RBAC 403, `FINALIZED` 409). v2.3.2 chỉ bump `2.3.2` (config/health/package/Sidebar), không đổi API/CSDL/migration. v2.3.3 bổ sung 4 test cấu hình AI (`GET/PUT /settings/ai`: mặc định + RBAC + che API key + audit + xóa key + admin, validate provider/endpoint/timeout/temperature/max_tokens/prompt, AI Advisory dùng cấu hình/prompt đã lưu, health flags có `ai_endpoint_configured`), không thêm migration (dùng bảng `app_settings` sẵn có).
- **Migration**: giữ `0001_initial_evat_core` → `0002_evat_v21_big_update` (v2.3.0/v2.3.3 không thêm bảng/cột CSDL); 10 bảng dự án + `knowledge_overrides` đều `ENABLE/FORCE RLS`; không có bảng What-If/Attack Tree.
- **Frontend**: typecheck sạch, `8 passed` (2 tệp), `tsc --noEmit` sạch, build production thành công (ELK Web Worker chunk riêng, Inter bundle offline).
- **Playwright live**: `ALL 143 CHECKS PASSED` — 0 console/page/HTTP/external/request failure (đã loại trừ đúng 1 phản hồi 422 chủ đích của test Excel lỗi); Level 0 có **8/8 khung Trust Boundary** + **2 Trust Boundary tích hợp** (`CORP.EVAT.LOCAL`, `app`) không lồng khung trùng tên, 2 khối phức hợp viền kép; nhãn cạnh gộp còn 12 nhãn/16 luồng (5 nhãn gộp), `maxDistance=24 ≤ 80`, `internalOutside=0`; hình học 1440/1280/1024: `dangling=0`, `shortStems=0`, `edgeNode=0`, `clippedPaths=0`, `clippedNodes=0`, `textOverflow=0`, `truncated=0`, `labelNode=0`, `labelLabel=0`, `labelFrame=0`, `headerBadge=0`, `frameMinWidth=0`, `labelsAboveNodes=true`, khoảng trống nhãn–viền nét đứt ≥10px, **casing 16/16**, **neutral 16/16**, **blue=0**, **laneOverlaps=0**; zoom 1440/1280 mở rộng/1024 = 100%/86%/64%, 1280 thu gọn 95.8% (≥90%), header 1 hàng ở 1280; **Spotlight v2.3.2**: hover cạnh dùng `#2563EB` dày 2.5px, 15 cạnh + 11 nhãn không liên quan mờ 0.15, 2 viền endpoint, overlay trên node; click ghim cạnh giữ highlight khi rời chuột, `Esc` nhả về opacity 1; hover node `fw-edge` giữ sáng 8 cạnh liên quan + node lân cận, ghim node giữ highlight, click nền trống nhả ghim; dark mode dùng `#60A5FA` + casing `#0F172A`; Level 1 Spotlight hoạt động; Attack Path/What-If tắt Spotlight đúng; xuất PNG 2x/3x nền trắng (`#ffffff`) 2448×1580 / 3672×2370, SVG nền trắng 56.699 bytes có 16 casing, không còn hit-path/Spotlight artifact; tên tệp đúng view (`evat-dfd-level0`, `evat-dfd-attack-path`, `evat-dfd-focus-db-01`, `evat-dfd-chi-tiet-corp-evat-local`, `evat-dfd-level1`); Level 1 CỔNG BIÊN dedupe (4 pill, 2 pill `×N`); Attack Path dash động 2.4s; What-If eliminated dash 2.8s; layout 1360/px-6/py-5, copy đã cắt gọn; **Sidebar**: active indicator khớp tâm dọc cả 5 tab (maxDiff=0.38px ≤2px), 3 nhóm menu + badge sống, footer không lặp vai trò, thu gọn `240↔64px` lưu localStorage qua reload, tooltip hover, canvas 1280 mở rộng 1040→1216px, `sidebarShiftPx=0`, dark mode surface tách lớp, badge `v2.3.3`; **v2.3.3**: Login card đơn căn giữa, dự án card full-width, menu `⋯` DFD chỉ còn 4 mục phụ, header Xác minh `Tải lại → Xuất dữ liệu → ⋯`, progress bar + `AnimatedNumber` ở Xác minh/Tổng quan/TCVN, drawer/override gọn và form 36px khớp nhau, Cài đặt 3 tab lưu bền + đổi theme, DEV_INFRA chỉ đọc và API ghi trả 403; Retest snapshot-to-snapshot + live, xuất Excel từ UI và menu; Excel round-trip UI cập nhật 2 dòng + toast lỗi 422 rõ 2 dòng; bundle UI import tạo dự án `DRAFT` mới, export từ menu dự án, xóa sạch 0 bản ghi; đủ 4 tài khoản, RBAC/403, STRIDE segmented tabs, evidence upload/lightbox/delete, DEV_INFRA chỉ đọc, ELK worker `200` qua CSP.
- **Docker Compose**: build + stack sạch healthy, health `version=2.3.3`, `rls_enabled_tables=10/10`, `rls_forced_all=true`; CSP Nginx có `worker-src 'self' blob:`; ELK Web Worker tải `200` qua Nginx không lỗi console/CSP; bằng chứng ghi vào volume `evat_evidence`, còn nguyên sau restart backend, bị xóa sạch (0 tệp, 0 bản ghi) khi xóa dự án.
- **Excel thực tế**: `evat-report.xlsx` đúng 5 sheet `Tổng quan`, `Bảng 3 lớp`, `Đường tấn công & Choke Point`, `STRIDE`, `TCVN 11930 (Sơ bộ)`; cột 19 `finding_ref_id` ẩn (`S.hidden=true`), conditional formatting chỉ `G2:G46`/`M2:M46`, DataValidation `J2:J46`/`L2:L46`, CRITICAL `#8B0000`, 0 UUID thô, 0 chuỗi `% tuân thủ TCVN 11930`; `evat-retest-diff.xlsx` đúng 5 sheet `Tổng quan Retest`, `Đã khắc phục`, `Còn tồn tại`, `Phát sinh mới`, `Đường tấn công đã chặn`, 0 UUID thô.
- **Bundle `.evat.zip` thực tế**: `manifest.json` schema `evat.bundle.v1` + `project.json` schema `evat.bundle.project.v1`, SHA-256/kích thước từng tệp khớp manifest, 45 findings/33 node thô/37 cạnh thô/2 bằng chứng (gồm bằng chứng STRIDE) sau round-trip.
- **Anti-hardcode scan**: 0 vi phạm.

Các kiểm chứng hình học được thực hiện trực tiếp trên DOM SVG của canvas (`scripts/verify_live.mjs`) và trên bộ dữ liệu mẫu; script cũng kiểm tra sạch DB sau khi xóa dự án tạm và không có request ra ngoài `127.0.0.1`.

---

## 6. Bảo mật & tuân thủ đặc tả

- **RLS**: **10 bảng dự án** (`projects`, `ingest_batches`, `graph_nodes`, `graph_edges`, `findings`, `finding_verifications`, `stride_assessments`, `assessment_snapshots`, `audit_logs`, `evidence_attachments`) bật `ENABLE` + `FORCE ROW LEVEL SECURITY`; bảng `knowledge_overrides` cũng bật `ENABLE + FORCE` theo tenant. Policy theo `app.tenant_id`/`app.user_id`; role runtime `evat_app` không phải superuser và không `BYPASSRLS`.
- **Append-only**: trigger `evat_append_only_guard` chặn sửa/xóa dữ liệu dự án `FINALIZED` trên cả 10 bảng; dự án `DRAFT/TEST` xóa sạch 0 bản ghi còn lại (kể cả audit và tệp bằng chứng vật lý).
- **RBAC**: đúng 4 vai trò; `DEV_INFRA` chỉ đọc; `PLATFORM_ADMIN` bị `403` với API dự án và không thấy menu dự án.
- **Zero-leak sanitizer**: che `[REDACTED]` trước khi ghi DB cho secret K8s, mật khẩu, token, API key, chuỗi kết nối.
- **Xác minh**: `original_severity` luôn lấy từ DB; `lateral_movement_warning` tính lại từ structured flags (`critical_cve`, `privileged`, `host_network`, `any_any`, `dcsync`, `cleartext_secret`) mỗi lần POST/PATCH/PUT (Fix 4); `evidence_note` bắt buộc ≥ 3 ký tự; thiếu kiểm soát bù khi `MITIGATED_BY_CONTROL` → `422`; bulk verification all-or-nothing và ghi audit `verification.bulk_recorded`.
- **Bằng chứng**: chỉ nhận `.png/.jpg/.jpeg/.webp/.txt/.log/.json/.csv/.pdf`, tối đa 10 MB, kiểm tra magic bytes/UTF-8/JSON, tên tệp chống path traversal, lưu local bằng tên ngẫu nhiên + SHA-256, phục vụ qua API có kiểm tra quyền dự án (không public URL), xóa dự án dọn sạch tệp.
- **Air-gap**: không external request; CSP `default-src 'self'`; font/elkjs bundle trong build; Nginx chỉ proxy nội bộ tới `backend:8000`.
- **Feature flags**: `EVAT_ENABLE_CLOUD_IAC=false`, `EVAT_ENABLE_AI_ADVISORY=false` mặc định; AI chỉ gọi endpoint nội bộ/ZDR đã cấu hình, đầu ra luôn `UNVERIFIED`.
- **TCVN 11930:2017**: mọi nơi hiển thị/xuất đều ghi rõ **“Ánh xạ tham chiếu kỹ thuật (sơ bộ)”**; không hiển thị tỷ lệ `% tuân thủ TCVN 11930`; trạng thái dùng `Chưa có phát hiện / Cần rà soát / Cần ưu tiên`.
- **Không hardcode dữ liệu mẫu** trong `backend/app/` và `frontend/src/` — được kiểm tra tự động bởi `scripts/anti_hardcode_scan.py`.

---

## 7. Cấu trúc thư mục

```text
.
├── backend/
│   ├── alembic/                 # 0001_initial_evat_core → 0002_evat_v21_big_update
│   ├── app/
│   │   ├── api/routes/          # auth, projects, graph, verifications, stride, overview, admin, health, architecture,
│   │   │                        # evidences, exports, knowledge, tcvn, what_if, bundles
│   │   ├── core/                # config, db/RLS, rbac, security, errors
│   │   ├── engines/             # acl, attack_simulator (Exploitable Pivot), clustering, dfd_overview,
│   │   │                        # entity_resolution, remediation_planner, sanitizer, stride,
│   │   │                        # verification, what_if, tcvn_mapper
│   │   ├── ingestors/           # registry, builtins, host_audit, network/ (common, structured,
│   │   │                        # csv_rules, cisco, fortigate, paloalto, builder), network.py facade,
│   │   │                        # nessus, k8s, ad, architecture
│   │   ├── knowledge/           # CVE→CWE→STRIDE, guided prompts, tcvn_11930, evat-arch-v1.{schema.json,sample.yaml,extraction-prompt.txt}
│   │   ├── models/              # SQLAlchemy models + RLS policies
│   │   └── services/            # ingest, analysis, stride, verification, bulk_verification, evidence,
│   │                            # graph_override, what_if, tcvn, knowledge, snapshot, project, admin,
│   │                            # audit, bundle_service, excel_import_service, export_service +
│   │                            # exporters/{context,json,excel,retest_excel,drawio}
│   ├── tests/                   # 62 pytest (unit, API, RLS/RBAC, blind rename, addendum v2.2.0 + v2.3.0/v2.3.1/v2.3.2/v2.3.3)
│   └── Dockerfile
├── frontend/
│   ├── public/                  # logo EVAT, favicon
│   ├── src/
│   │   ├── components/          # UI primitives, motion, layout (Sidebar/AppShell), KpiLayers, VerificationDrawer, DiagramCanvas
│   │   ├── features/            # what-if, evidence, graph-override, bulk-verify, tcvn, export
│   │   ├── lib/diagram/         # layout (Level0 Trust Boundary, label merge, Fix 5), elkGeometry, elkWorker, text, export
│   │   ├── pages/               # Login, Projects, Ingest, Diagram, Stride, Verifications, Overview, Admin
│   │   ├── stores/              # auth, project, theme, toast
│   │   └── styles/theme.css     # Flat Slate + Blue (Light/Dark)
│   └── Dockerfile
├── deploy/
│   ├── nginx/nginx.conf         # SPA + proxy /api + CSP/security headers
│   └── postgres/init/01_app_role.sh
├── docs/                        # ARCHITECTURE.md, API.md
├── samples/                     # Nessus/K8s/Network/AD/Host Audit/Evidence/Knowledge
├── scripts/
│   ├── seed_demo.py             # tạo dự án demo EVAT-DEMO qua API
│   ├── verify_live.mjs          # Playwright live E2E + geometric checks (143 checks)
│   └── anti_hardcode_scan.py    # quét hardcode/eval/air-gap
├── docker-compose.yml
└── .env.example
```

---

## 8. Biến môi trường chính

Tất cả biến backend dùng tiền tố `EVAT_` (xem `backend/app/core/config.py`). Các biến quan trọng:

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `EVAT_DATABASE_URL` | `postgresql+psycopg2://evat_app:evat_app_pwd@127.0.0.1:55432/evat` | Kết nối runtime (role `evat_app`, bị RLS) |
| `EVAT_MIGRATION_DATABASE_URL` | `postgresql+psycopg2://evat_owner:evat_owner_pwd@127.0.0.1:55432/evat` | Kết nối Alembic/seed (role owner) |
| `EVAT_JWT_SECRET` | chuỗi dev | **Bắt buộc đổi khi triển khai thật** |
| `EVAT_ACCESS_TOKEN_TTL_MINUTES` | `720` | Thời hạn JWT |
| `EVAT_SEED_DEMO_USERS` | `true` | Seed 4 tài khoản demo |
| `EVAT_DEMO_PASSWORD` | `Evat@2026` | Mật khẩu demo |
| `EVAT_SERVE_FRONTEND` | `false` | Backend tự phục vụ `frontend/dist` |
| `EVAT_FRONTEND_DIST` | `../frontend/dist` | Đường dẫn SPA build |
| `EVAT_AUTO_MIGRATE` | `true` | Tự chạy migration khi khởi động |
| `EVAT_EVIDENCE_DIR` | `/data/evidences` | Thư mục lưu tệp bằng chứng đính kèm (Docker dùng volume `evat_evidence`) |
| `EVAT_MAX_EVIDENCE_BYTES` | `10485760` | Giới hạn tệp bằng chứng (10 MB, hard cap) |
| `EVAT_ENABLE_CLOUD_IAC` | `false` | Cờ Cloud/IaC (khóa mặc định) |
| `EVAT_ENABLE_AI_ADVISORY` | `false` | Cờ AI Advisory |
| `EVAT_AI_ENDPOINT` / `EVAT_AI_API_KEY` / `EVAT_AI_MODEL` | rỗng | Endpoint LLM nội bộ/ZDR |
| `EVAT_CORS_ORIGINS` | localhost:5173/8090 | Danh sách origin CORS |
| `EVAT_MAX_UPLOAD_BYTES` | `52428800` | Giới hạn upload dữ liệu nạp (50 MB) |

---

## 9. Triển khai air-gapped

1. Trên máy build có mạng nội bộ/registry: `docker compose build` (hoặc `docker build -t evat-backend:2.3.3 ./backend` và `docker build -t evat-frontend:2.3.3 -f frontend/Dockerfile .`).
2. `docker save` các image (`postgres:16-alpine`, `evat-backend`, `evat-frontend`) → chuyển vào vùng cách ly → `docker load`.
3. Chuyển mã nguồn/compose (không cần `node_modules`, `dist`) và tạo `.env` với mật khẩu mạnh; chạy `docker compose up -d --no-build` (hoặc dùng internal registry).
4. Kiểm tra `GET /api/v1/health` trả `status: ok`, `db: true`, `version: 2.3.3`, `rls_forced_all: true`, `rls_enabled_tables: 10`, `rls_expected_tables: 10`, `flags` đúng; kiểm tra trình duyệt không có request ra ngoài (DevTools → Network).
5. Sao lưu định kỳ volume `evat_pgdata` **và** `evat_evidence`; xoay `EVAT_JWT_SECRET` khi cần; tắt seed demo trên production.

---

## 10. Ghi chú phạm vi

- Bản **v2.3.3** (trên v2.3.2): hoàn thiện UI theo 7 phản hồi (Login card gọn căn giữa; Dự án/Nạp dữ liệu cân đối card full-width; cắt chữ thừa trong drawer/override/evidence; căn input/select/button 36px, sm 32px; menu `⋯` DFD không trùng export, Xác minh đặt export trước `⋯`; animation progress + số liệu ở Xác minh/Tổng quan/TCVN; thêm **Cài đặt** 3 tab Provider AI/Prompt AI/Giao diện với `GET/PUT /settings/ai`, che API key, RBAC sửa/chỉ đọc, audit, dùng cấu hình/prompt khi gọi AI Advisory); không thêm migration/bảng, giữ nguyên RBAC/RLS/append-only/air-gap.
- Bản **v2.3.2** (trên v2.3.1): bổ sung Spotlight hover/ghim cạnh–node (Level 0/1, Esc/click nền nhả ghim, tắt khi Attack Path/What-If), dây mặc định trung tính + casing cầu vượt 4.5px + legend khớp màu, nới tách làn ELK (`edgeEdge=20`, `edgeNode=18`, lưới làn 18px) và làm sạch xuất PNG/SVG; bump version `2.3.2`, không đổi API/CSDL/migration.
- Bản v2.3.1 (micro-fix trên v2.3.0): sửa triệt để active indicator Sidebar bằng đo ref/`ResizeObserver` + accent bar, thiết kế lại surface/thẻ dự án/nhóm menu/badge sống/icon rail 64px/tooltip/footer gọn; DFD Level 0 tích hợp Trust Boundary trùng tên vào khối phức hợp (bỏ hộp lồng hộp) và khóa khoảng trống nhãn–viền nét đứt ≥10px; không đổi API/CSDL, giữ nguyên bất biến air-gap/RBAC/RLS/append-only.
- Bản v2.3.0 (nền v2.2.0): giữ toàn bộ bất biến air-gapped, zero-AI core, RBAC 4 vai trò, RLS 10 bảng, append-only FINALIZED, xóa sạch DRAFT/TEST; bổ sung Trust Boundary frame + gộp/khóa nhãn cạnh + dedupe CỔNG BIÊN + PNG 2x/3x/SVG nền trắng chuẩn báo cáo; cắt copy thừa, layout 1360/gap-4, `motion.tsx`, sidebar indicator/popover/theme motion, animated dash chỉ Attack Path/What-If; portable bundle `.evat.zip`; Excel Retest Diff 5 sheet + round-trip nhập Excel xác minh với cột ẩn `finding_ref_id`.
- Bản v2.2.0 (nền v2.1.0): giữ toàn bộ bất biến air-gapped, zero-AI core, RBAC 4 vai trò, RLS 10 bảng, append-only FINALIZED, xóa sạch DRAFT/TEST và phạm vi ADDENDUM; bổ sung DFD 2 tầng + Focus + ELK Web Worker, Exploitable Pivot + Remediation Planner, schema `evat.arch.v1` + mẫu/prompt trích xuất, Excel 5 sheet với CF chỉ G/M, và tinh gọn giao diện (sidebar phẳng, header DFD 1 hàng, bỏ banner trùng lặp, accordion tùy chỉnh thủ công).
- Bản v2.1.0 thực thi ADDENDUM ngày 2026-12-29: giữ nền VA-First và 3 lát cắt SAC v2; bổ sung Host Audit, parser mạng doanh nghiệp, bằng chứng đính kèm, xác minh hàng loạt, What-If không lưu CSDL, Manual Override 3 thao tác, TCVN 11930 tham chiếu sơ bộ, kho tri thức nội bộ, export `.xlsx`/JSON/Draw.io và siết Fix 1–5.
- **Đã bỏ theo ADDENDUM**: Attack Tree (UI/API/bảng), lưu What-If vào DB (không bảng/API/UI lịch sử kịch bản), xuất Word `.docx`/`python-docx`, full CRUD node/edge.
- Cloud/IaC nằm ngoài luồng mặc định, chỉ giữ cổng feature flag tắt sẵn.
- Các thành phần bị cắt bỏ theo đặc tả: Jira Tag, VEX, Co-modeling 90 phút, Assumptions, Risk Acceptance rườm rà, kiến trúc chia tab đồ thị rời rạc.
- EVAT là tên sản phẩm mới; tiền tố biến môi trường dùng `EVAT_` thay cho `SAC_` trong đặc tả gốc.
