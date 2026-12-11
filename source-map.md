# source-map — Algieba Vigil

최종 확인: 2026-12-11 · 측정 기준: git 추적 파일 78개, 약 6809줄 (Cargo.lock 제외)
읽지 않는 경로: `target/`, `Cargo.lock`

## 디렉터리

| 경로 | 용도 |
|---|---|
| `Cargo.toml` | 워크스페이스 정의, 공용 의존성 버전 |
| `docs/TECH_STACK.md` | 기술 스택 결정과 이유 |
| `docs/structure.html` | 전체 구조 그림 |
| `crates/vigil-common/` | 공용 타입·모듈 트레이트 |
| `crates/vigil-agent/` | 호스트 에이전트 (Linux 파일 tail, Windows 이벤트 로그 → gzip NDJSON 전송) |
| `crates/vigil-server/` | 수집 서버 (axum): 수집 → 파싱 → ClickHouse 저장 → 탐지 → 이벤트 → PostgreSQL 저장 |
| `crates/vigil-detect/` | 탐지 룰(임계치·순서)과 알림→이벤트 묶기 |
| `crates/vigil-store/` | 저장소: 로그는 ClickHouse, 알림·이벤트는 PostgreSQL |
| `crates/vigil-ai/` | AI 분석: Prompt 가명 처리, 이벤트 문맥, Claude Messages API 클라이언트 |
| `crates/vigil-{soar,vuln}/` | 아직 골격(lib.rs 12줄)만 있음 |
| `deploy/build-agent.ps1` | 이 PC에서 Linux 에이전트 크로스 빌드(zigbuild, glibc 2.31) → `dist/vigil-agent-linux-x86_64.tar.gz` |
| `deploy/install-agent.ps1` | 패키지를 `user@host`로 scp 후 설치·재시작 (설정 파일 유지) |
| `deploy/storage/` | 저장소 호스트용 `docker-compose.yml`(PostgreSQL 17, ClickHouse 25.8), `.env.example` |
| `deploy/storage-tunnel.ps1` | 예비용 PC → 저장소 SSH 터널 (15432→5432, 18123→8123). 지금은 보안 그룹 `vigil-storage`로 직접 연결 |
| `deploy/dev-server.ps1` | 저장소 루트 `.env`(git 제외)를 읽어 서버 실행 |
| `deploy/windows/agent.toml.example` | Windows 호스트용 에이전트 설정 예시 (Security 채널, 이벤트 ID 목록) |
| `deploy/windows/install-agent.ps1` | 관리자 PowerShell: 빌드(-Build) → Program Files 복사 → ProgramData 설정(최초만) → 서비스 `VigilAgent` 등록·시작, 업그레이드 겸용 |
| `deploy/windows/uninstall-agent.ps1` | 서비스·바이너리 제거 (`-Purge`면 ProgramData까지) |
| `deploy/linux/suricata/configure.sh` | Ubuntu suricata 패키지를 센서로 설정 (HOME_NET, af-packet+BPF, eve 축소, ET Open 룰, 재시작). 원본은 `suricata.yaml.dist` |
| `deploy/linux/` | 호스트에서 실행되는 설치 파일: `install.sh`, `vigil-agent.service`(systemd), `agent.toml.example` |

## 파일별

### vigil-common/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `lib.rs` | 모듈 선언, `Timestamp`(= jiff) |
| `raw.rs` | 에이전트→서버 원본 로그 `RawLog`, `SourceKind`(+`dataset()`) |
| `log.rs` | 정규화 로그(ECS 기반) |
| `event.rs` / `alert.rs` / `risk.rs` | 이벤트(사건), 알림, 위험 점수 |
| `entity.rs` | 호스트·사용자·IP 엔티티 |
| `ids.rs` | UUID v7 기반 id 타입 (`AgentId`, `LogId` …) |
| `command.rs` | 서버→에이전트 대응 명령 |
| `module.rs` | 모듈 트레이트 (`Source` 등) |
| `bus.rs` | 모듈 간 메시지 버스 |
| `config.rs` / `error.rs` | 설정, 공용 오류 |

### vigil-agent/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `main.rs` | 진입점, `Args`(`--config`, `--service`), `run(config, shutdown)`, `make_source()` |
| `service.rs` | Windows 서비스 모드: SCM 등록·중지 처리, `agent.log` 파일 로그 (Windows 전용) |
| `config.rs` | `AgentConfig`, `[server]`, `[batch]`, `[spool]`, `[[source]]`(`path` 또는 `channel`+`event_ids`) |
| `tail.rs` | `FileTail`: 파일 추적, 회전 처리 (unix/비unix 분기) |
| `winlog.rs` | `WinEventLog`: `EvtQuery`로 채널 폴링, `EventRecordID` 위치 저장, XML 렌더 (Windows 전용, 그 외는 오류) |
| `shipper.rs` | `Shipper`: 배치 → `POST /api/v1/ingest` (gzip NDJSON), 재시도 |
| `spool.rs` | 전송 실패 배치 디스크 보관 |
| `state.rs` | agent_id·오프셋 저장 |
| `host.rs` | 호스트명 |

### vigil-server/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `main.rs` | 진입점, `VIGIL_LISTEN`·`VIGIL_PG_URL`·`VIGIL_CH_*` 환경 변수, `router()` |
| `ingest.rs` | `ingest()`: gzip NDJSON → `RawLog` 검증, 4xx/2xx 규칙 |
| `parse/mod.rs` | `normalize()`: `RawLog` → `LogRecord`, BOM 제거, 못 읽은 줄도 보관 |
| `parse/linux_auth.rs` | auth.log: syslog 머리(RFC3339/고전), sshd 실패·성공, sudo |
| `parse/suricata.rs` | Suricata eve.json: 공통 5-튜플·flow_id, alert(서명·심각도·MITRE), dns, http, tls, ssh, flow |
| `parse/windows.rs` | Windows 이벤트 XML: 4624/4625 로그온, 4688 프로세스, 4720/4732/4740 계정, 1102 로그 삭제 |
| `state.rs` | `AppState`: `Store` + 탐지 파이프라인(`Detector`, `EventGrouper`), `ingest()`(로그 저장 실패 시 503, 생성·알림 추가 이력), `apply_to_event()`, 시작 시 열린 이벤트 복원 |
| `ai.rs` | `POST /api/v1/events/{id}/ai-analysis`: 문맥 → 가명 → Claude → 복원 → 이력(`AiAnalysis`), 보낸 내용·대응표 반환. 키 없으면 503 |
| `triage.rs` | 이벤트 처리: `patch_event`(상태·담당자·판정, 종료엔 판정 필수), `add_note`, 변경마다 이력 기록 |
| `view.rs` | `stats/logs/alerts/events/event/page`, `EventView`(위험도 라벨 "40 중간", 출발지/목적지 IP 구분), `event_detail()`(알림·이력 포함), DB 오류 시 503 |
| `page.html` | 확인용 화면(카드·이벤트·알림·호스트·로그+필터, 이벤트 상세·처리 패널, AI로 분석하기 버튼·결과·보낸 내용), `include_str!` |

### vigil-ai/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `lib.rs` | 흐름 설명 (문맥 → 가명 처리 → Claude → 복원) |
| `redact.rs` | Prompt 모듈 `Pseudonymizer`(`Redactor`): IP/계정/호스트 → `IP_n`/`USER_n`/`HOST_n`, 본문 속 IP 자동 탐지, 토큰 단위 치환, `restore()` |
| `context.rs` | `build()`: 이벤트·알림·로그 샘플(최대 40건) → JSON 문맥 + 가명 대상 목록 `EventContext` |
| `claude.rs` | `ClaudeAnalyzer`(`Analyzer`): raw HTTP `POST /v1/messages`, 구조화 출력(JSON schema), 거절·길이 초과 처리, `ClaudeConfig::from_env()`(`ANTHROPIC_API_KEY`, `VIGIL_AI_MODEL`) |

### vigil-detect/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `bruteforce.rs` | `BruteForce`(`Detector`) + `Profile`(`SSH`, `WINDOWS_LOGON`): 같은 IP 실패 5연결/5분 → high 알림, 창 안에서는 기존 알림 갱신, 이어진 성공 → critical. 루프백은 그룹 키에 호스트명 |
| `suricata.rs` | `SuricataAlerts`(`Detector`): eve alert → 알림(Single), 같은 서명+출발지는 5분 안에서 한 알림으로 갱신, severity 1/2/3 → high/medium/low |
| `group.rs` | `EventGrouper`: 같은 `group_key` + 30분 창 → 한 이벤트(`EVT-0001`), 위험도 = 룰 심각도 + 공격 단계, `restore()`/`prune()`/`update()`/`placed()`, 종료된 이벤트엔 새 알림 안 붙음 |
| `lib.rs` | 모듈 선언, `secs_between()` |

### vigil-store
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `src/lib.rs` | `Store::connect()`(마이그레이션·DDL 적용), `StoreConfig`, `StoreError` |
| `src/logs.rs` | ClickHouse `logs`: `insert_logs()`, `logs(LogFilter)`, `logs_by_ids()`, `log_stats()` |
| `src/meta.rs` | PostgreSQL: `save_event/save_alert`(업서트), `update_event()`, `add_activity/activities`, `alerts/events/event`, `recent_open_events()`, `meta_counts()` |
| `schema/clickhouse.sql` | `logs` 테이블 (MergeTree, 일 파티션, TTL) |
| `migrations/0001_alerts_events.sql` | `events`, `alerts` 테이블 (sqlx 마이그레이션) |
| `migrations/0002_event_activities.sql` | `event_activities` 이력 테이블 |

## 라우트 (vigil-server)

| 메서드 · 경로 | 처리 |
|---|---|
| `GET /` | 확인용 HTML (2초 자동 갱신) |
| `GET /healthz` | `ok` |
| `POST /api/v1/ingest` | `ingest::ingest` |
| `GET /api/v1/stats` | `view::stats` |
| `GET /api/v1/logs?limit=N&action=&source_ip=&host=` | `view::logs` (정규화 로그, 최신순, 최대 1000) |
| `GET /api/v1/alerts?limit=N` | `view::alerts` (최신순, `event_id` 포함) |
| `GET /api/v1/events` | `view::events` (최신순, `risk_label`·IP·사용자 포함) |
| `GET /api/v1/events/{id}` | `view::event` (`EVT-0001` 또는 `1`, 알림·이력 포함) |
| `PATCH /api/v1/events/{id}` | `triage::patch_event` (`status`, `owner`, `resolution`, `actor`) |
| `POST /api/v1/events/{id}/notes` | `triage::add_note` (`message`, `actor`) |

## 작업별 시작 파일

| 작업 | 시작 파일 |
|---|---|
| 새 로그 소스 종류 추가 | `vigil-common/src/raw.rs` → `vigil-agent/src/config.rs`, `main.rs`의 `make_source()` |
| 에이전트 전송 방식 | `vigil-agent/src/shipper.rs`, `spool.rs` |
| 수집 API 변경 | `vigil-server/src/ingest.rs`, `main.rs` |
| 저장소 스키마·쿼리 | `vigil-store/schema/`, `migrations/`, `src/logs.rs`, `src/meta.rs` |
| 개발 서버 실행 | `deploy/storage-tunnel.ps1` → `deploy/dev-server.ps1` |
| 탐지 룰 | `vigil-detect/src/bruteforce.rs` (예시), `vigil-server/src/state.rs`의 `detectors` 등록 |
| 새 로그 형식 파싱 | `vigil-server/src/parse/mod.rs` → 소스별 파일 |
| 이벤트 묶기·위험도 | `vigil-detect/src/group.rs` |
| 이벤트 처리(상태·담당·메모) | `vigil-server/src/triage.rs` |
| 확인 화면 | `vigil-server/src/page.html` |
| 에이전트 배포 (Linux) | `deploy/build-agent.ps1` → `deploy/install-agent.ps1 ubuntu@<host>` |
| Suricata 센서 설정 | `deploy/linux/suricata/configure.sh <iface> <home_net>` (대상 호스트에서 sudo) |
| 에이전트 배포 (Windows) | `deploy/windows/install-agent.ps1 -Build` (관리자) |
| 기술 결정 확인 | `docs/TECH_STACK.md` |
