<p align="left">
  <img src="frontend/public/evat-logo.png" alt="EVAT" width="88" />
</p>

# EVAT — Evidence-based Vulnerability Assessment & Threat modeling

Nền tảng **đánh giá lỗ hổng và mô hình hóa mối đe dọa dựa trên bằng chứng** theo định hướng **VA-First**, xây dựng từ đặc tả SAC v2 trên một repository sạch. EVAT gom dữ liệu quét lỗ hổng (Nessus), Kubernetes, cấu hình mạng và Active Directory (BloodHound) vào **một đồ thị hợp nhất**, trình bày sơ đồ DFD gọn theo vùng/khối thành phần, ánh xạ STRIDE 2 lớp, xác minh bằng chứng với ma trận rủi ro tồn dư tất định, mô phỏng đường tấn công xuyên miền và theo dõi retest.

- **100% air-gapped**: không CDN, không font ngoài, không worker ngoài, không `eval`; Inter và `elkjs` được bundle offline trong build.
- **Zero-AI Core**: mọi phân tích phơi nhiễm, STRIDE, đường tấn công và rủi ro tồn dư đều chạy bằng luật tất định. AI Advisory mặc định tắt và mọi gợi ý luôn gắn `UNVERIFIED`.
- **Multi-tenant + RLS**: `ENABLE + FORCE ROW LEVEL SECURITY` trên 9/9 bảng dữ liệu dự án; khóa append-only chỉ bật với dự án `FINALIZED`.
- **Giao diện tiếng Việt**, theme **Flat Slate + Blue** (Light/Dark), thời gian `UTC+7`, toast góc dưới bên phải, không hiển thị UUID thô.

Tài liệu chi tiết: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/API.md](docs/API.md)

---

## 1. Tính năng theo 5 menu nghiệp vụ + Quản trị

| Menu | Chức năng chính |
| --- | --- |
| **Dự án & Nạp dữ liệu** | Quản lý dự án (`DRAFT / ACTIVE / TEST / FINALIZED`), nạp `.nessus`, Kubernetes (`LIVE_SNAPSHOT` / `STATIC_MANIFEST`), Network (YAML/JSON cấu hình thiết bị, ACL), AD (BloodHound JSON), `architecture.yaml`. Chặn Helm thô `{{ ... }}`, file rỗng, YAML/JSON lỗi, zip-bomb/path traversal bằng `422`; sanitizer che `[REDACTED]` cho `Secret.data/stringData`, mật khẩu, token, API key. Xóa sạch dự án `DRAFT/TEST` (0 bản ghi còn lại). |
| **Sơ đồ DFD** | Một canvas duy nhất: `DFD Chuẩn` / `Attack Path` / `Thu gọn báo cáo`; bật/tắt lớp `Mạng`, `App/K8s`, `AD`. Gom khối theo tương đương bảo mật (Security-Equivalence Clustering) kèm **Outlier Breakout**, **Subdiagram** drill-down, luồng `Quan sát` / `Suy luận [Inferred]` (xác nhận hoặc bỏ), ngăn xác minh tại chỗ, Diagram Lint, xuất SVG/PNG/Draw.io/JSON. Zoom mặc định ≥ 70%. |
| **Rủi ro & STRIDE** | Ma trận STRIDE-per-element cho khối thành phần + STRIDE-per-interaction cho luồng cắt biên; mapper 3 tầng offline `CVE → CWE → STRIDE`; guided prompts cho ô trống; ghi chú thủ công có kết luận (`Cần kiểm tra thêm`, `Đã có kiểm soát`, `Chấp nhận rủi ro`, `Không áp dụng`); AI Advisory tùy chọn mặc định tắt. |
| **Xác minh & Tồn dư** | 5 trạng thái chuẩn `UNVERIFIED`, `CONFIRMED`, `MITIGATED_BY_CONTROL`, `FALSE_POSITIVE`, `NOT_APPLICABLE`; bắt buộc `evidence_note` (và loại kiểm soát bù khi giảm thiểu); ma trận hạ bậc siết chặt; khóa `original_severity` theo DB; giữ cờ `lateral_movement_warning` khi sửa; feedback loop chạy lại mô phỏng đường tấn công ngay sau khi lưu. |
| **Tổng quan & Retest** | KPI 3 lớp (rủi ro gốc → trạng thái xác minh → rủi ro tồn dư), đường tấn công tới Crown Jewel, top Choke Points theo Exposure Reduction; snapshot baseline/retest; diff `Fixed / Still Open / New` và đường tấn công bị chặn; xuất Excel `.xlsx` / JSON chuẩn hóa / Draw.io. |
| **Quản trị** | Quản lý người dùng & RBAC 4 vai trò, Audit Log toàn hệ thống, bật/tắt feature flags (`EVAT_ENABLE_CLOUD_IAC`, `EVAT_ENABLE_AI_ADVISORY`), sức khỏe hệ thống (DB, 9/9 bảng FORCE RLS, phiên bản, cờ máy chủ). `PLATFORM_ADMIN` nhận `403` khi truy cập dữ liệu dự án. |

### RBAC 4 vai trò (giữ nguyên, không thêm/đổi tên)

| Vai trò | Quyền |
| --- | --- |
| `VA_LEAD` | Đọc/ghi dữ liệu dự án, nạp dữ liệu, xác minh bằng chứng, quản lý trạng thái dự án, xem audit dự án. |
| `VA_ENGINEER` | Đọc/ghi dữ liệu dự án, nạp dữ liệu, xác minh bằng chứng, xem audit dự án. |
| `DEV_INFRA` | Chỉ đọc dữ liệu dự án; mọi thao tác ghi trả `403 READ_ONLY_ROLE`. |
| `PLATFORM_ADMIN` | Quản trị người dùng, feature flags, audit toàn hệ thống; **không truy cập dữ liệu dự án** (`403 PLATFORM_ADMIN_NO_PROJECT_ACCESS`). |

---

## 2. Kiến trúc

```mermaid
flowchart LR
  subgraph Client["Trình duyệt (air-gapped)"]
    UI["React + TypeScript + Vite<br/>Tailwind · Zustand · elkjs bundled"]
  end
  subgraph Edge["Nginx (Docker) / FastAPI static (local)"]
    NG["SPA + CSP + proxy /api"]
  end
  subgraph API["FastAPI"]
    AUTH["Auth JWT + RBAC 4 vai trò"]
    ING["Ingestors + Sanitizer<br/>Nessus · K8s · Network · AD · Architecture"]
    ENG["Deterministic Engines<br/>Entity Resolution · ACL/LPM · Clustering<br/>Attack Simulator · STRIDE Mapper · Residual Matrix"]
    SVC["Services + Audit + Export"]
  end
  subgraph DB["PostgreSQL 16"]
    PG[("JSONB + Alembic<br/>9/9 bảng FORCE RLS<br/>append-only khi FINALIZED")]
  end
  UI -->|"/api/v1"| NG --> AUTH & ING & SVC
  ING --> ENG --> SVC --> PG
  AUTH --> PG
```

- **Backend**: Python 3.12, FastAPI 0.115, SQLAlchemy 2, Alembic, Pydantic v2, `lxml`, `defusedxml`, `PyYAML`, `openpyxl`.
- **Frontend**: React 18, TypeScript 5.7, Vite 6, TailwindCSS 4, Zustand 5, `elkjs` 0.9.3 (bundled offline), `@fontsource-variable/inter` (bundle offline), `lucide-react`.
- **Database**: PostgreSQL 16 với `JSONB`, migration `0001_initial_evat_core.py`; role runtime `evat_app` (`NOSUPERUSER NOBYPASSRLS`) tách khỏi role migration/owner `evat_owner`.
- **Bảo mật**: JWT HS256, mật khẩu băm scrypt, CSP nghiêm (`script-src 'self'`), security headers, CORS giới hạn, upload giới hạn kích thước/zip-bomb, audit log mọi hành động quan trọng.

Chi tiết thuật toán, mô hình dữ liệu và quyết định thiết kế: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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
- `backend` (FastAPI + Alembic, chạy bằng user không phải root, healthcheck `/api/v1/health`).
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
(cd backend && uvicorn app.main:app --host 127.0.0.1 --port 8090)

# 3) Frontend dev (cửa sổ khác) — proxy /api sang 8090
cd frontend && npm ci && npm run dev   # http://127.0.0.1:5173

# Hoặc build SPA và để backend phục vụ cùng cổng 8090:
cd frontend && npm run build
cd backend && EVAT_SERVE_FRONTEND=true EVAT_APP_ENV=production \
  uvicorn app.main:app --host 127.0.0.1 --port 8090
```

Backend tự chạy `alembic upgrade head` (trừ khi `EVAT_AUTO_MIGRATE=false`) và seed 4 tài khoản demo khi `EVAT_SEED_DEMO_USERS=true`.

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
- `samples/ad/bloodhound.json` — người dùng, nhóm, máy trạm, domain controller (9 phát hiện AD).

Tạo dự án demo `EVAT-DEMO` với đầy đủ baseline, 7 xác minh bằng chứng, ghi chú STRIDE và retest (cần API đang chạy):

```bash
python scripts/seed_demo.py --reset
```

Kết quả seed hiện tại: 43 phát hiện (7 đã xác minh, độ phủ 16.3%), điểm rủi ro `138.0 → 127.5` (giảm 7.6%), 13 → 10 đường tấn công (3 đường bị chặn), 1 ghi chú STRIDE thủ công.

### Quy trình sử dụng mẫu

1. Đăng nhập `lead` → tạo dự án → nạp lần lượt 4 tệp mẫu ở menu **Dự án & Nạp dữ liệu**.
2. Mở **Sơ đồ DFD**: xem chế độ `DFD Chuẩn`, `Attack Path`, `Thu gọn báo cáo`; bật/tắt lớp; nhấp đúp khối gom để mở sơ đồ con; bấm node/flow để xác minh tại chỗ; xác nhận/bỏ luồng `[Inferred]`.
3. Mở **Rủi ro & STRIDE**: xem ô tự động, guided prompts, ghi chú thủ công; bật AI Advisory trong **Quản trị → Tính năng** nếu có endpoint nội bộ.
4. Mở **Xác minh & Tồn dư**: lọc/tìm kiếm, ghi bằng chứng, xem preview tồn dư và cảnh báo bypass di chuyển ngang.
5. Mở **Tổng quan & Retest**: tạo snapshot baseline, xác minh, tạo snapshot retest, xem diff và xuất Excel/JSON/Draw.io/SVG/PNG.

---

## 5. Kiểm thử & nghiệm thu

```bash
# Backend: 32 tests (unit + API + RLS + RBAC + blind rename SHA-256)
cd backend
EVAT_DATABASE_URL='postgresql+psycopg2://evat_app:evat_app_pwd@127.0.0.1:55432/evat_test' \
EVAT_MIGRATION_DATABASE_URL='postgresql+psycopg2://evat_owner:evat_owner_pwd@127.0.0.1:55432/evat_test' \
python -m pytest tests/ -q

# Frontend: typecheck + 7 vitest + build
cd frontend && npm run typecheck && npm run test && npm run build

# Anti-hardcode + zero-eval + air-gap scan
python3 scripts/anti_hardcode_scan.py

# Playwright live E2E: 59 checks (cần server đang chạy + Chromium của Playwright)
node scripts/verify_live.mjs
```

Kết quả nghiệm thu gần nhất:

- **Backend**: `32 passed` — bao gồm RLS 9/9 bảng, cô lập tenant, RBAC 4 vai trò, xóa sạch `DRAFT/TEST`, append-only `FINALIZED`, sanitizer, parser K8s/Nessus/Network/AD, ACL first-match + LPM + shadowed rules, clustering/outlier, ma trận hạ bậc, feedback loop, STRIDE, snapshot/retest, export, blind rename pass khóa SHA-256 `8f842bec…5479a27`.
- **Frontend**: typecheck sạch, `7 passed`, build production thành công (~1.84 MB JS, Inter bundle offline).
- **Playwright live**: `ALL 59 CHECKS PASSED` — geometric checks `dangling=0`, `shortStems=0`, `edgeNode=0`, `clippedPaths=0`, `clippedNodes=0`, `textOverflow=0`, `truncated=0`, `labelNode=0`, `labelLabel=0`, `labelsAboveNodes=true`, zoom 85%; luồng đầy đủ 4 tài khoản, RBAC/403, xác minh, retest diff, export, dark theme; 0 console/page/HTTP/external/request failure (chỉ 1 lỗi 422 cố ý khi nạp Nessus sai).
- **Anti-hardcode scan**: 0 vi phạm (93 tệp nguồn + 3 tệp build).

Các kiểm chứng hình học được thực hiện trực tiếp trên DOM SVG của canvas (`scripts/verify_live.mjs`) và trên bộ dữ liệu mẫu; script cũng kiểm tra sạch DB sau khi xóa dự án tạm và không có request ra ngoài `127.0.0.1`.

---

## 6. Bảo mật & tuân thủ đặc tả

- **RLS**: 9 bảng dự án (`projects`, `ingest_batches`, `graph_nodes`, `graph_edges`, `findings`, `finding_verifications`, `stride_assessments`, `assessment_snapshots`, `audit_logs`) bật `ENABLE` + `FORCE ROW LEVEL SECURITY`; policy theo `app.tenant_id`/`app.user_id`; role runtime `evat_app` không phải superuser và không `BYPASSRLS`.
- **Append-only**: trigger `evat_append_only_guard` chặn sửa/xóa dữ liệu dự án `FINALIZED`; dự án `DRAFT/TEST` xóa sạch 0 bản ghi còn lại (kể cả audit liên quan).
- **RBAC**: đúng 4 vai trò; `DEV_INFRA` chỉ đọc; `PLATFORM_ADMIN` bị `403` với API dự án và không thấy menu dự án.
- **Zero-leak sanitizer**: che `[REDACTED]` trước khi ghi DB cho secret K8s, mật khẩu, token, API key, chuỗi kết nối.
- **Xác minh**: `original_severity` luôn lấy từ DB; `lateral_movement_warning` chỉ suy từ structured flags (`critical_cve`, `privileged`, `host_network`, `any_any`, `dcsync`, `cleartext_secret`), không quét text; sửa bản ghi giữ nguyên cờ; `evidence_note` bắt buộc ≥ 3 ký tự; thiếu kiểm soát bù khi `MITIGATED_BY_CONTROL` → `422`.
- **Air-gap**: không external request; CSP `default-src 'self'`; font/elkjs bundle trong build; Nginx chỉ proxy nội bộ tới `backend:8000`.
- **Feature flags**: `EVAT_ENABLE_CLOUD_IAC=false`, `EVAT_ENABLE_AI_ADVISORY=false` mặc định; AI chỉ gọi endpoint nội bộ/ZDR đã cấu hình, đầu ra luôn `UNVERIFIED`.
- **Không hardcode dữ liệu mẫu** trong `backend/app/` và `frontend/src/` — được kiểm tra tự động bởi `scripts/anti_hardcode_scan.py`.

---

## 7. Cấu trúc thư mục

```text
.
├── backend/
│   ├── alembic/                 # migration 0001_initial_evat_core
│   ├── app/
│   │   ├── api/routes/          # auth, projects, graph, verifications, stride, overview, admin, health
│   │   ├── core/                # config, db/RLS, rbac, security, errors
│   │   ├── engines/             # acl, attack_simulator, clustering, entity_resolution, sanitizer, stride, verification
│   │   ├── ingestors/           # nessus, k8s, network, ad, architecture
│   │   ├── knowledge/           # bảng tra offline CVE→CWE→STRIDE, guided prompts
│   │   ├── models/              # SQLAlchemy models + RLS policies
│   │   └── services/            # ingest, analysis, stride, verification, snapshot, export, admin, audit
│   ├── tests/                   # 32 pytest (unit, API, RLS/RBAC, blind rename)
│   └── Dockerfile
├── frontend/
│   ├── public/                  # logo EVAT, favicon
│   ├── src/
│   │   ├── components/          # UI primitives, layout, KpiLayers, VerificationDrawer, DiagramCanvas
│   │   ├── lib/diagram/         # layout, elkGeometry, text, export
│   │   ├── pages/               # Login, Projects, Ingest, Diagram, Stride, Verifications, Overview, Admin
│   │   ├── stores/              # auth, project, theme, toast
│   │   └── styles/theme.css     # Flat Slate + Blue (Light/Dark)
│   └── Dockerfile
├── deploy/
│   ├── nginx/nginx.conf         # SPA + proxy /api + CSP/security headers
│   └── postgres/init/01_app_role.sh
├── docs/                        # ARCHITECTURE.md, API.md
├── samples/                     # bộ dữ liệu mẫu Nessus/K8s/Network/AD
├── scripts/
│   ├── seed_demo.py             # tạo dự án demo EVAT-DEMO qua API
│   ├── verify_live.mjs          # Playwright live E2E + geometric checks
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
| `EVAT_ENABLE_CLOUD_IAC` | `false` | Cờ Cloud/IaC (khóa mặc định) |
| `EVAT_ENABLE_AI_ADVISORY` | `false` | Cờ AI Advisory |
| `EVAT_AI_ENDPOINT` / `EVAT_AI_API_KEY` / `EVAT_AI_MODEL` | rỗng | Endpoint LLM nội bộ/ZDR |
| `EVAT_CORS_ORIGINS` | localhost:5173/8090 | Danh sách origin CORS |
| `EVAT_MAX_UPLOAD_BYTES` | `52428800` | Giới hạn upload (50 MB) |

---

## 9. Triển khai air-gapped

1. Trên máy build có mạng nội bộ/registry: `docker compose build` (hoặc `docker build -t evat-backend:2.0.0 ./backend` và `docker build -t evat-frontend:2.0.0 -f frontend/Dockerfile .`).
2. `docker save` các image (`postgres:16-alpine`, `evat-backend`, `evat-frontend`) → chuyển vào vùng cách ly → `docker load`.
3. Chuyển mã nguồn/compose (không cần `node_modules`, `dist`) và tạo `.env` với mật khẩu mạnh; chạy `docker compose up -d --no-build` (hoặc dùng internal registry).
4. Kiểm tra `GET /api/v1/health` trả `status: ok`, `db: true`, `rls_forced_all: true`, `rls_enabled_tables: 9`, `rls_expected_tables: 9`, `flags` đúng; kiểm tra trình duyệt không có request ra ngoài (DevTools → Network).
5. Sao lưu volume `evat_pgdata` định kỳ; xoay `EVAT_JWT_SECRET` khi cần; tắt seed demo trên production.

---

## 10. Ghi chú phạm vi

- Bản này giữ đúng phạm vi 3 lát cắt của đặc tả SAC v2: (1) nền tảng sạch + unified graph + K8s/Nessus + DFD gọn; (2) STRIDE 2 lớp + xác minh bằng chứng + feedback loop; (3) Network/AD + attack simulator xuyên miền + retest/export.
- Cloud/IaC nằm ngoài luồng mặc định, chỉ giữ cổng feature flag tắt sẵn.
- Các thành phần bị cắt bỏ theo đặc tả: Jira Tag, VEX, Co-modeling 90 phút, Assumptions, Risk Acceptance rườm rà, kiến trúc chia tab đồ thị rời rạc.
- EVAT là tên sản phẩm mới; tiền tố biến môi trường dùng `EVAT_` thay cho `SAC_` trong đặc tả gốc.
