# source-map — Algieba Vigil

최종 확인: 2026-12-11 · 측정 기준: git 추적 파일 55개, 약 3,910줄 (Cargo.lock 제외)
읽지 않는 경로: `target/`, `Cargo.lock`

## 디렉터리

| 경로 | 용도 |
|---|---|
| `Cargo.toml` | 워크스페이스 정의, 공용 의존성 버전 |
| `docs/TECH_STACK.md` | 기술 스택 결정과 이유 |
| `docs/structure.html` | 전체 구조 그림 |
| `crates/vigil-common/` | 공용 타입·모듈 트레이트 |
| `crates/vigil-agent/` | 호스트 에이전트 (파일 tail → gzip NDJSON 전송) |
| `crates/vigil-server/` | 수집 서버 (axum): 수집 → 파싱 → 탐지 → 이벤트, 메모리 보관 |
| `crates/vigil-detect/` | 탐지 룰(임계치·순서)과 알림→이벤트 묶기 |
| `crates/vigil-{store,ai,soar,vuln}/` | 아직 골격(lib.rs 12줄)만 있음 |
| `deploy/build-agent.ps1` | 이 PC에서 Linux 에이전트 크로스 빌드(zigbuild, glibc 2.31) → `dist/vigil-agent-linux-x86_64.tar.gz` |
| `deploy/install-agent.ps1` | 패키지를 `user@host`로 scp 후 설치·재시작 (설정 파일 유지) |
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
| `main.rs` | 진입점, `--config` (기본 /etc/vigil/agent.toml) |
| `config.rs` | `AgentConfig`, `[server]`, `[batch]`, `[spool]`, `[[source]]` |
| `tail.rs` | `FileTail`: 파일 추적, 회전 처리 (unix/비unix 분기) |
| `shipper.rs` | `Shipper`: 배치 → `POST /api/v1/ingest` (gzip NDJSON), 재시도 |
| `spool.rs` | 전송 실패 배치 디스크 보관 |
| `state.rs` | agent_id·오프셋 저장 |
| `host.rs` | 호스트명 |

### vigil-server/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `main.rs` | 진입점, `VIGIL_LISTEN`(기본 0.0.0.0:7514), `router()` |
| `ingest.rs` | `ingest()`: gzip NDJSON → `RawLog` 검증, 4xx/2xx 규칙 |
| `parse/mod.rs` | `normalize()`: `RawLog` → `LogRecord`, BOM 제거, 못 읽은 줄도 보관 |
| `parse/linux_auth.rs` | auth.log: syslog 머리(RFC3339/고전), sshd 실패·성공, sudo |
| `state.rs` | `AppState`: 배치마다 파싱→`Detector`→`EventGrouper`, 로그 링버퍼·알림·이벤트·통계, `LogFilter` |
| `view.rs` | `stats/logs/alerts/events/event/page`, `EventView`(위험도 라벨 "40 중간") |
| `page.html` | 확인용 화면(카드·이벤트·알림·호스트·로그+필터), `include_str!` |

### vigil-detect/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `ssh.rs` | `SshBruteForce`(`Detector`): 같은 IP 실패 5연결/5분 → high 알림, 창 안에서는 기존 알림 갱신; 이어진 성공 → critical "then success" |
| `group.rs` | `EventGrouper`: 같은 `group_key` + 30분 창 → 한 이벤트(`EVT-0001`), 위험도 = 룰 심각도 + 공격 단계 |
| `lib.rs` | 모듈 선언, `secs_between()` |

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
| `GET /api/v1/events/{id}` | `view::event` (`EVT-0001` 또는 `1`, 알림 목록 포함) |

## 작업별 시작 파일

| 작업 | 시작 파일 |
|---|---|
| 새 로그 소스 종류 추가 | `vigil-common/src/raw.rs` → `vigil-agent/src/config.rs` |
| 에이전트 전송 방식 | `vigil-agent/src/shipper.rs`, `spool.rs` |
| 수집 API 변경 | `vigil-server/src/ingest.rs`, `main.rs` |
| 저장소 연결 | `vigil-store/src/lib.rs`, `vigil-server/src/state.rs` 대체 |
| 탐지 룰 | `vigil-detect/src/ssh.rs` (예시), `vigil-server/src/state.rs`의 `detectors` 등록 |
| 새 로그 형식 파싱 | `vigil-server/src/parse/mod.rs` → 소스별 파일 |
| 이벤트 묶기·위험도 | `vigil-detect/src/group.rs` |
| 확인 화면 | `vigil-server/src/page.html` |
| 에이전트 배포 | `deploy/build-agent.ps1` → `deploy/install-agent.ps1 ubuntu@<host>` |
| 기술 결정 확인 | `docs/TECH_STACK.md` |
