# Algieba Vigil

**Rust로 만든 SIEM + AI 분석 + SOAR 통합 보안 플랫폼**

Windows·Linux 호스트와 Suricata IDS에서 로그를 모으고, Sigma 룰로 탐지해 사건(이벤트)으로 묶고,
Claude로 사건을 분석하고, 분석가가 승인한 대응(IP 차단)을 에이전트가 실행합니다.
수집부터 탐지·분석·대응까지 한 제품 안에서 이어지는 흐름을 직접 설계하고 구현한 1인 포트폴리오 프로젝트입니다.

> **English summary** — Algieba Vigil is a single-developer SIEM + AI analysis + SOAR platform written in Rust.
> A Rust agent ships Windows Event Log, Linux auth.log and Suricata EVE logs to an axum server, which normalizes
> them (ECS-style), stores logs in ClickHouse and alerts/events in PostgreSQL, detects with Sigma rules (rsigma)
> plus built-in threshold rules, groups alerts into incidents, asks Claude for an analysis after pseudonymizing
> IPs/users/hosts, and proposes playbook actions (IP block via nftables) that run on the agent only after an analyst
> approves them. A React UI covers triage, log search, rule testing, SOAR approval and CVE inventory.

---

## 목차

- [무엇을 하나](#무엇을-하나)
- [모듈 구성 (Aegis · Prompt · Scout · Loupe)](#모듈-구성-aegis--prompt--scout--loupe)
- [아키텍처](#아키텍처)
- [주요 기능](#주요-기능)
- [기술 스택](#기술-스택)
- [크레이트 구조](#크레이트-구조)
- [빌드와 실행](#빌드와-실행)
- [데모 시나리오](#데모-시나리오)
- [화면](#화면)
- [로드맵](#로드맵)
- [설계 문서](#설계-문서)

---

## 무엇을 하나

| 단계 | 하는 일 |
|---|---|
| **수집** | 호스트에 설치하는 Rust 에이전트가 Linux `auth.log`, Suricata `eve.json`, Windows 이벤트 로그(Security 등 채널)를 읽어 gzip NDJSON 배치로 서버에 보냅니다. 전송 실패 시 디스크에 쌓았다가 다시 보냅니다. |
| **정규화·저장** | 서버가 소스별 파서로 ECS 기반 공통 형식으로 바꿔 ClickHouse에 저장합니다. 못 읽은 줄도 원본 그대로 보관합니다. |
| **탐지** | Sigma 룰(Aegis)과 내장 임계치 룰(SSH·Windows 로그온 무차별 대입), Suricata IDS 알림이 알림을 만듭니다. |
| **사건 묶기** | 같은 묶음 키의 알림을 30분 창으로 하나의 이벤트(`EVT-0001`)로 묶고, 룰 심각도·공격 단계·관련 취약점으로 위험도를 매깁니다. |
| **AI 분석** | 이벤트 상세에서 "AI로 분석하기"를 누르면 Prompt 모듈이 IP·계정·호스트를 가명으로 바꾼 뒤 Claude에 보내고, 결과를 원래 값으로 복원해 이력에 남깁니다. |
| **대응 (SOAR)** | 플레이북이 알림에 맞춰 "출발지 IP 차단"을 제안하고, 분석가가 승인하면 에이전트가 nftables로 정해진 시간만큼 막습니다. |
| **취약점** | 에이전트가 보낸 설치 패키지 목록을 OSV·CISA KEV·EPSS와 맞춰 보고, 이벤트와 관련된 CVE를 이어 위험도에 더합니다. |

## 모듈 구성 (Aegis · Prompt · Scout · Loupe)

Vigil은 기본 SIEM 기능 위에 이름 붙인 모듈을 얹는 구조입니다. AI가 없어도 수집·탐지·대응은 동작하고,
`ANTHROPIC_API_KEY`를 넣으면 AI 기능이 켜집니다.

| 모듈 | 역할 | 상태 | 구현 위치 |
|---|---|---|---|
| **Aegis** | 탐지 룰 관리: Sigma 룰 파일, 룰별 켜기·끄기, 7일 알림 수·오탐률, 저장된 로그/원본 줄로 룰 테스트(조건별 추적) | ✅ 구현 | `crates/vigil-detect`, `rules/sigma/`, `web/src/pages/Aegis.tsx` |
| **Prompt** | AI 호출 전 가명 처리 게이트웨이: IP·계정·호스트 → `IP_1`·`USER_1`·`HOST_1`, 응답 복원, 실제로 보낸 내용과 대응표를 화면에 공개 | ✅ 구현 | `crates/vigil-ai/src/redact.rs` |
| **Loupe** | 기간 단위로 대량 로그를 창(window)별로 나눠 AI로 정밀 분석 | 🗓 계획 | 모듈 ID·작업 종류만 정의 (`vigil-common/src/module.rs`) |
| **Scout** | AI가 가설을 세워 로그를 훑는 위협 헌팅 리포트 | 🗓 계획 | "준비 중" 화면 (`web/src/pages/Placeholder.tsx`) |

SOAR(플레이북 → 승인 → 에이전트 실행)와 취약점(CVE) 모듈은 별도 크레이트로 구현되어 있습니다.

## 아키텍처

```mermaid
flowchart LR
    subgraph Hosts["감시 대상 호스트"]
        direction TB
        WIN["Windows<br/>이벤트 로그"]
        LNX["Linux<br/>auth.log"]
        SUR["Suricata<br/>eve.json"]
        AG["vigil-agent<br/>(Rust 단일 바이너리)"]
        NFT["nftables<br/>inet vigil"]
        WIN --> AG
        LNX --> AG
        SUR --> AG
        AG -. 승인된 차단 실행 .-> NFT
    end

    subgraph Server["vigil-server (axum)"]
        direction TB
        ING["수집 API<br/>/api/v1/ingest"]
        PAR["파서·정규화<br/>(ECS 기반)"]
        DET["탐지<br/>Aegis Sigma · 임계치 · Suricata"]
        GRP["이벤트 묶기<br/>위험도 계산"]
        SOAR["SOAR<br/>플레이북 → 제안"]
        VULN["취약점<br/>OSV · KEV · EPSS"]
        AI["AI 분석<br/>Prompt 가명 처리"]
        ING --> PAR --> DET --> GRP
        DET --> SOAR
        VULN --> GRP
        GRP --> AI
    end

    CH[("ClickHouse<br/>로그")]
    PG[("PostgreSQL<br/>알림·이벤트·조치·계정")]
    CLAUDE["Claude API"]
    OSV["OSV · CISA KEV · FIRST EPSS"]
    UI["웹 UI<br/>React + Vite"]
    ANALYST(("분석가"))

    AG -- "gzip NDJSON 배치" --> ING
    AG -- "하트비트 · 패키지 목록" --> Server
    AG -- "10초마다 명령 폴링" --> SOAR
    PAR --> CH
    GRP --> PG
    SOAR --> PG
    AI <--> CLAUDE
    VULN <--> OSV
    UI <--> Server
    ANALYST --> UI
```

**설계에서 신경 쓴 점**

- **서버와 에이전트가 같은 타입을 공유합니다.** `vigil-common`의 `RawLog`, `ResponseCommand`, `Heartbeat`, `Inventory`를 양쪽이 그대로 씁니다.
- **대응은 항상 사람이 승인합니다.** 플레이북은 제안만 하고, 승인된 명령도 에이전트가 로컬 정책(만료 10분, 서버 주소·`never_block` 제외, 최대 차단 시간)으로 한 번 더 거릅니다. 차단은 nftables 집합의 timeout으로 걸어서, 서버가 사라져도 시간이 지나면 커널이 스스로 풉니다.
- **에이전트는 서버로 연결만 합니다.** 대응 명령도 에이전트가 10초마다 가져가는(poll) 방식이라 호스트에 들어오는 포트를 열 필요가 없습니다.
- **AI에는 실제 식별자를 보내지 않습니다.** 가명 처리 후 보낸 내용을 그대로 화면에 보여 줘서 무엇이 나갔는지 확인할 수 있습니다. 구조화 출력(JSON schema)으로 판정을 받습니다.
- **탐지 엔진은 트레이트 뒤에 둡니다.** Sigma 평가는 `rsigma`를 쓰고 `Detector` 트레이트로 감싸 교체할 수 있게 했습니다. 임계치 룰과 위험 점수는 직접 구현했습니다.
- **재시작에 강합니다.** 열린 이벤트를 시작 시 복원하고, 에이전트는 읽은 위치(파일 오프셋, Windows `EventRecordID`)를 저장하며 전송 실패분은 스풀에 보관합니다.

## 주요 기능

### 수집 (vigil-agent)
- Linux: 파일 tail(로그 회전 처리) — `auth.log`/`secure`, Suricata `eve.json`
- Windows: `EvtQuery`로 채널 폴링, 이벤트 ID 필터, **Windows 서비스**(`VigilAgent`)로 설치·제거 스크립트 제공
- gzip NDJSON 배치 전송, 재시도, 디스크 스풀, CA 지정·mTLS 클라이언트 인증서 설정 지원
- 1분 하트비트(버전·OS·수집 소스·스풀 대기 수) → 조용한 에이전트와 죽은 에이전트를 구분
- 6시간마다 설치 패키지 목록(dpkg) 전송

### 파싱
- Linux auth.log: sshd 로그인 실패·성공, sudo
- Windows: 4624/4625 로그온, 4688 프로세스 생성, 4720/4732/4740 계정, 1102 로그 삭제
- Suricata EVE: alert(서명·심각도·MITRE), dns, http, tls, ssh, flow

### 탐지 · Aegis
- Sigma 룰 22개 기본 제공 (Linux 8, Windows 14) — 예: root SSH 로그인, sudo CVE-2019-14287, LSASS 덤프, 인코딩된 PowerShell, 섀도 복사본 삭제, 보안 로그 삭제
- 내장 룰: SSH·Windows 로그온 무차별 대입(같은 IP 5회/5분 → high, 이어진 성공 → critical), Suricata 알림
- 룰 켜기·끄기(관리자), 파일 다시 읽기, 룰별 7일 알림·30일 오탐률
- **룰 테스트**: 저장된 로그나 붙여 넣은 원본 줄 × 룰 하나/전체/작성 중 초안 → 조건별 매칭 추적 트리

### 이벤트 처리 (Triage)
- 상태·담당자·판정(정탐/오탐) 변경, 메모, 전체 처리 이력
- 엔터티 피벗: IP·사용자·호스트에서 로그 검색·관련 이벤트로 바로 이동
- 로그 검색: 문자열·기간·호스트·소스·동작·IP·사용자 필터

### AI 분석 · Prompt
- 이벤트·알림·로그 샘플(최대 40건)로 문맥 구성 → 가명 처리 → Claude Messages API → 복원
- 공식 Rust SDK가 없어 `reqwest`로 얇은 클라이언트를 직접 구현 (거절·길이 초과 처리 포함)
- API 키가 없으면 AI 기능만 꺼지고 나머지는 정상 동작

### SOAR
- YAML 플레이북(`playbooks/`): `when.rules`(룰 id, `*` 접두사, 최소 수준) → `block_ip` + 지속 시간(1분~1일)
- 흐름: 알림 → 제안 → 승인/거절 → 에이전트 전달 → 결과 보고 → 자동 만료 또는 "지금 해제"
- 보호 주소(`VIGIL_SOAR_PROTECT`, 루프백·멀티캐스트 등)는 제안 단계에서 제외
- 상태 변경은 `WHERE status = …` 조건부 업데이트로 한 번만 일어나게 함

### 취약점 (CVE)
- 패키지 목록 → OSV querybatch(바뀐 권고만 다시 받기) → CISA KEV·FIRST EPSS 보강, CVSS 3.x 점수 직접 계산
- 알림 글 속 CVE, 공격받은 서비스(SSH → openssh 등)로 이벤트와 취약점을 연결해 위험도에 가산

### 계정 · 보안
- 로컬 계정 + argon2id, HttpOnly 세션 쿠키(토큰은 SHA-256 해시만 저장)
- 역할 3단계(조회자·분석가·관리자), 15분 안에 5회 실패하면 5분 잠금, 인증 감사 기록, 콘솔용 비밀번호 재설정 스크립트

### 웹 UI
- 보안 개요(처리할 일 상위 8개, 수집 상태, 대응 조치 카드, 시간별 알림 차트), 이벤트 목록·상세 4탭, 로그 검색, Aegis, SOAR, 취약점, 계정 설정
- 라이트/다크 테마, 5초 폴링, 연결 끊김 표시

## 기술 스택

| 영역 | 선택 |
|---|---|
| 언어 | Rust (edition 2024) |
| 비동기 런타임 | tokio |
| 웹 서버 | axum 0.8 |
| 로그 저장소 | ClickHouse 25.8 (`clickhouse` 크레이트) |
| 메타데이터 저장소 | PostgreSQL 17 (`sqlx`, 마이그레이션) |
| 탐지 엔진 | `rsigma-parser` / `rsigma-eval` + 자체 임계치·묶기 로직 |
| HTTP 클라이언트 | `reqwest` (rustls) |
| AI | Claude Messages API (직접 구현한 클라이언트) |
| 웹 UI | React 19, Vite, TypeScript, TanStack Router/Query/Table, Tailwind CSS 4, Apache ECharts |
| 인증 | 세션 쿠키 + argon2id |
| 호스트 방화벽 | nftables |
| 배포 | Docker Compose(저장소), systemd 서비스(Linux 에이전트), Windows 서비스(Windows 에이전트) |

선택 이유와 검토한 대안은 [`docs/TECH_STACK.md`](docs/TECH_STACK.md)에 정리했습니다.

## 크레이트 구조

```
algieba-vigil/
├── crates/
│   ├── vigil-common/   공용 타입: 원본·정규화 로그, 알림, 이벤트, 엔터티, 대응 명령, 하트비트, 인벤토리
│   ├── vigil-agent/    호스트 에이전트: 파일 tail, Windows 이벤트 로그, 전송·스풀, 대응(nftables), 패키지 목록
│   ├── vigil-server/   axum 서버: 수집 API, 파서, 탐지 파이프라인 조립, REST API, 인증, 웹 UI 서빙
│   ├── vigil-detect/   탐지: Sigma 룰 로드·평가·추적, 임계치 룰, Suricata 알림, 룰 목록·스위치, 이벤트 묶기
│   ├── vigil-store/    저장소: ClickHouse(로그), PostgreSQL(알림·이벤트·조치·계정·취약점)
│   ├── vigil-ai/       AI: Prompt 가명 처리, 이벤트 문맥 구성, Claude 클라이언트
│   ├── vigil-soar/     SOAR: 플레이북 파일, 알림 → 조치 제안, 보호 주소(Guard)
│   └── vigil-vuln/     취약점: OSV, CISA KEV, EPSS, CVSS 계산, 알림 ↔ 취약점 연결 규칙
├── rules/sigma/        Aegis Sigma 룰 (linux/, windows/)
├── playbooks/          SOAR 플레이북 YAML
├── web/                React 웹 UI (빌드 결과를 서버가 서빙)
├── deploy/             저장소 compose, 에이전트 빌드·설치 스크립트, Suricata 센서 설정
└── docs/               기술 스택, 구조도, Aegis·SOAR 개념 문서
```

파일 단위 지도와 API 라우트 목록은 [`source-map.md`](source-map.md)에 있습니다.

## 빌드와 실행

### 준비물
- Rust (edition 2024를 지원하는 stable 툴체인)
- Node.js + npm (웹 UI 빌드)
- Docker (ClickHouse·PostgreSQL)

### 1. 저장소 띄우기

```bash
cd deploy/storage
cp .env.example .env      # POSTGRES_PASSWORD, CLICKHOUSE_PASSWORD 설정
docker compose up -d
```

### 2. 웹 UI 빌드

```bash
cd web
npm install
npm run build             # web/dist → 서버가 함께 서빙
```

### 3. 서버 실행

저장소 루트에 `.env`(git 제외)를 만들고 실행합니다.

```ini
VIGIL_LISTEN=0.0.0.0:7514
VIGIL_PG_URL=postgres://vigil:<password>@<storage-host>:5432/vigil
VIGIL_CH_URL=http://<storage-host>:8123
VIGIL_CH_PASSWORD=<password>
VIGIL_ADMIN_PASSWORD=<첫 관리자 비밀번호>   # 계정이 하나도 없을 때만 사용
# 선택
ANTHROPIC_API_KEY=...                       # 넣으면 AI 분석 켜짐
VIGIL_SOAR_PROTECT=10.0.0.0/8               # 차단하면 안 되는 주소
```

```powershell
.\deploy\dev-server.ps1     # .env를 읽어 cargo run -p vigil-server
```

또는 환경 변수를 직접 넣고 `cargo run -p vigil-server`. 브라우저에서 `http://localhost:7514`로 접속합니다.
웹 UI 개발 중에는 `cd web && npm run dev`(5173 → 7514 프록시)를 씁니다.

| 환경 변수 | 기본값 | 설명 |
|---|---|---|
| `VIGIL_LISTEN` | `0.0.0.0:7514` | 수신 주소 |
| `VIGIL_PG_URL` | (필수) | PostgreSQL 접속 URL |
| `VIGIL_CH_URL` · `VIGIL_CH_PASSWORD` | (필수) | ClickHouse 접속 |
| `VIGIL_CH_USER` · `VIGIL_CH_DATABASE` | `vigil` | ClickHouse 사용자·DB |
| `VIGIL_LOG_RETENTION_DAYS` | `30` | 로그 보관 기간(TTL) |
| `VIGIL_ADMIN_USER` · `VIGIL_ADMIN_PASSWORD` | — | 첫 관리자 계정 생성 |
| `VIGIL_RULES_DIR` | `rules/sigma` | Sigma 룰 폴더 |
| `VIGIL_PLAYBOOKS_DIR` | `playbooks` | 플레이북 폴더 |
| `VIGIL_SOAR_PROTECT` | — | 차단 제외 주소(CIDR 목록) |
| `ANTHROPIC_API_KEY` · `VIGIL_AI_MODEL` | — | AI 분석 |

### 4. 에이전트 설치

**Linux** (이 PC에서 크로스 빌드 → 대상 호스트에 설치)

```powershell
.\deploy\build-agent.ps1                     # dist/vigil-agent-linux-x86_64.tar.gz
.\deploy\install-agent.ps1 <user>@<host>     # scp 후 systemd 서비스로 설치·재시작
```

설정 예시: [`deploy/linux/agent.toml.example`](deploy/linux/agent.toml.example). SOAR 대응을 쓰려면 `[response] enabled = true`.

**Windows** (관리자 PowerShell)

```powershell
.\deploy\windows\install-agent.ps1 -Build    # 빌드 → 설치 → VigilAgent 서비스 등록·시작
```

**Suricata 센서** (Ubuntu 대상 호스트에서)

```bash
sudo deploy/linux/suricata/configure.sh <iface> <home_net>
```

### 테스트

```bash
cargo test --workspace
cd web && npm run typecheck && npm run lint
```

> 현재 서버는 개발 모드(평문 HTTP)로 동작합니다. 에이전트 쪽 mTLS 설정은 구현되어 있지만, 서버 TLS 종단은 아직 연결하지 않았습니다.

## 데모 시나리오

제품이 보여 주려는 대표 흐름입니다. (Linux·Windows 에이전트와 Suricata 센서를 둔 개인 랩 환경 기준)

1. 공격 호스트에서 대상 Linux 서버로 SSH 비밀번호 대입을 시도합니다.
2. 에이전트가 `auth.log`를 보내고, 내장 룰이 같은 IP의 5회 실패를 잡아 **high** 알림 → 이벤트 `EVT-xxxx`가 생깁니다. 이어서 로그인에 성공하면 **critical**로 올라갑니다.
3. Suricata 센서가 같은 출발지의 IDS 알림을 잡으면, 30분 창 안에서 같은 이벤트로 묶여 위험도가 올라갑니다.
4. 이벤트 상세에서 **AI로 분석하기** → 가명 처리된 문맥이 Claude로 가고, 판정과 근거가 이력에 남습니다. "보낸 내용"에서 실제 전송 데이터를 확인할 수 있습니다.
5. 플레이북 `block-ssh-brute-force`가 출발지 IP 1시간 차단을 제안합니다. 분석가가 **승인**하면 에이전트가 10초 안에 nftables에 등록하고 결과를 보고합니다.
6. 1시간 뒤 커널이 자동으로 풀거나, 화면에서 **지금 해제**를 누릅니다.

Windows 쪽은 4625 로그온 실패 반복, 인코딩된 PowerShell 실행, 관리자 그룹 추가 등이 Sigma 룰로 잡힙니다.

## 화면

> 스크린샷은 로컬 Docker 저장소에 데모 로그(문서 예시용 IP 대역 `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)를 넣어 찍은 화면입니다. AI 분석은 꺼 둔 상태입니다.

| 화면 | 설명 |
|---|---|
| 보안 개요 | 처리할 일 상위 8개, 수집 상태, 대응 조치 요약, 24시간 알림 추이 |
| 이벤트 상세 | 개요(처리·메모·AI 분석·관련 취약점·대응 조치) / 알림 / 근거 로그 / 이력 |
| Aegis | 룰 목록·켜기 스위치·오탐률, 룰 상세(YAML), 룰 테스트 추적 트리 |
| SOAR | 승인 대기, 차단 중, 처리 기록, 플레이북·보호 주소 |
| 취약점 | 호스트별 CVE, KEV·CVSS·EPSS, 이벤트 연결 |

**보안 개요**

<img src="docs/screenshots/overview.png" alt="처리할 일 상위 목록, 에이전트 수집 상태, SOAR 승인 대기를 보여 주는 보안 개요" width="900">

**이벤트 상세**

<img src="docs/screenshots/event-detail.png" alt="SSH 무차별 대입 후 로그인 성공으로 묶인 이벤트 상세: 요약, 관련 엔티티, 위험도 구성, 대응 조치 승인 대기" width="900">

**SOAR 승인·실행**

<img src="docs/screenshots/soar.png" alt="플레이북이 제안한 IP 1시간 차단 두 건이 승인을 기다리는 SOAR 화면" width="900">

**Aegis 룰**

<img src="docs/screenshots/aegis-rules.png" alt="내장 임계치 룰과 Sigma 룰 목록, 7일 알림 수와 켜기 스위치" width="900">

## 로드맵

| 상태 | 항목 |
|---|---|
| ✅ | 수집(Linux auth.log, Windows 이벤트 로그, Suricata), 파싱, ClickHouse 저장 |
| ✅ | 내장 임계치 룰, 이벤트 묶기, 위험도 |
| ✅ | Aegis: Sigma 룰 엔진, 켜기·끄기, 룰 테스트 |
| ✅ | Prompt + AI 이벤트 분석 |
| ✅ | SOAR: 플레이북 제안 → 승인 → 에이전트 IP 차단(nftables) |
| ✅ | 취약점: 인벤토리, OSV·KEV·EPSS, 이벤트 연결 |
| ✅ | 로그인·역할·계정 관리, 에이전트 하트비트 |
| 🗓 | **Loupe**: 기간 단위 대량 로그 AI 분석 |
| 🗓 | **Scout**: 가설 기반 AI 위협 헌팅 리포트 |
| 🗓 | AI 감시 스케줄링, 기간 보고서(PDF) |
| 🗓 | journald·syslog 수집, Windows 대응 동작(방화벽·격리) |
| 🗓 | 서버 TLS·mTLS 종단, 서버+저장소 Docker Compose 원클릭 데모 |
| 🗓 | 외부 알림(웹훅·메일), 룰·플레이북 버전 관리와 승인 |

## 설계 문서

- [`docs/TECH_STACK.md`](docs/TECH_STACK.md) — 기술 스택 결정과 대안
- [`docs/structure.html`](docs/structure.html) — 전체 구조 한 장 요약
- [`docs/aegis-soar-concept.html`](docs/aegis-soar-concept.html) — Aegis 룰과 SOAR 승인·실행 개념
- [`rules/README.md`](rules/README.md) — Sigma 룰에서 쓸 수 있는 필드
- [`source-map.md`](source-map.md) — 파일별 지도, API 라우트

## 라이선스

MIT (`Cargo.toml` 기준). Suricata(GPLv2)는 링크하지 않고 별도 프로세스의 출력 파일만 읽습니다.
