# source-map — Algieba Vigil

최종 확인: 2026-12-15 · 측정 기준: git 추적 파일 217개, 약 20740줄 (Cargo.lock, web/package-lock.json 제외)
읽지 않는 경로: `target/`, `Cargo.lock`, `web/node_modules/`, `web/dist/`, `web/package-lock.json`

## 디렉터리

| 경로 | 용도 |
|---|---|
| `Cargo.toml` | 워크스페이스 정의, 공용 의존성 버전 |
| `docs/TECH_STACK.md` | 기술 스택 결정과 이유 |
| `docs/structure.html` | 전체 구조 그림 |
| `crates/vigil-common/` | 공용 타입·모듈 트레이트 |
| `crates/vigil-agent/` | 호스트 에이전트 (Linux 파일 tail, Windows 이벤트 로그 → gzip NDJSON 전송) |
| `crates/vigil-server/` | 수집 서버 (axum): 수집 → 파싱 → ClickHouse 저장 → 탐지 → 이벤트 → PostgreSQL 저장 |
| `crates/vigil-detect/` | 탐지: Aegis Sigma 룰(rsigma), 내장 임계치 룰, 룰 목록·켜기 스위치, 알림→이벤트 묶기 |
| `rules/sigma/` | Aegis Sigma 룰 파일(`linux/`, `windows/`, 룰 하나당 파일 하나). 쓰는 필드는 `rules/README.md` |
| `crates/vigil-store/` | 저장소: 로그는 ClickHouse, 알림·이벤트는 PostgreSQL |
| `crates/vigil-ai/` | AI 분석: Prompt 가명 처리, 이벤트 문맥, Claude Messages API 클라이언트 |
| `web/` | 웹 UI (React + Vite + TS, TanStack Router/Query/Table, Tailwind 4, ECharts). `npm run build` → `web/dist`를 서버가 서빙. `node_modules/`, `dist/`는 읽지 않음 |
| `crates/vigil-soar/` | SOAR: 플레이북 파일, 알림 → 조치 제안, 보호 주소(`Guard`) |
| `playbooks/` | SOAR 플레이북 YAML(파일 하나에 하나): `when.rules` → `action: block_ip` + `duration`, 항상 승인 필요 |
| `crates/vigil-vuln/` | 취약점: OSV 조회, CISA KEV·EPSS, CVSS 계산, 알림 ↔ 취약점 연결 규칙 |
| `deploy/build-agent.ps1` | 이 PC에서 Linux 에이전트 크로스 빌드(zigbuild, glibc 2.31) → `dist/vigil-agent-linux-x86_64.tar.gz` |
| `deploy/install-agent.ps1` | 패키지를 `user@host`(인자 없으면 `.env`의 `VIGIL_AGENT_SSH`)로 scp 후 설치·재시작 (설정 파일 유지) |
| `deploy/load-env.ps1` | `Import-VigilEnv`: 루트 `.env`를 환경 변수로 읽음. 배포 스크립트 공용 |
| `deploy/storage/` | 저장소 호스트용 `docker-compose.yml`(PostgreSQL 17, ClickHouse 25.8), `.env.example`, `clickhouse/low-memory*.xml`(4 GiB 호스트용: 진단 시스템 로그·프로파일러 끔, 캐시·병합 메모리 축소) |
| `deploy/storage-tunnel.ps1` | 예비용 PC → 저장소 SSH 터널 (15432→5432, 18123→8123). 지금은 방화벽에서 서버 PC만 허용해 직접 연결. 대상은 인자 또는 `.env`의 `VIGIL_STORAGE_SSH` |
| `deploy/dev-server.ps1` | 저장소 루트 `.env`(git 제외)를 읽어 서버 실행 |
| `.env.example` | 루트 `.env` 키 목록과 예시 값(문서용 IP). 랩 실제 주소는 `.env`에만 |
| `deploy/reset-password.py` | 로그인 못 할 때 계정 비밀번호 직접 재설정 (`.env`의 PG, 숨김 입력, argon2id, 세션 삭제, 감사 `password_reset`/`cli`) |
| `deploy/windows/agent.toml.example` | Windows 호스트용 에이전트 설정 예시 (Security 채널, 이벤트 ID 목록) |
| `deploy/windows/install-agent.ps1` | 관리자 PowerShell: 빌드(-Build) → Program Files 복사 → ProgramData 설정(최초만) → 서비스 `VigilAgent` 등록·시작, 업그레이드 겸용. 서버 주소는 `-Server` 또는 `.env`의 `VIGIL_AGENT_SERVER` |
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
| `command.rs` | 서버→에이전트 대응 명령 `ResponseCommand`/`ResponseAction`(`kind/target/describe`), 결과 `CommandOutcome`, 서버 쪽 상태 `ActionStatus`, 폴링 `AgentPoll`/`PollReply`, `COMMAND_TTL_SECS`(10분), `POLL_SECS`(10초) |
| `inventory.rs` | 에이전트 → 서버 패키지 목록 `Inventory`(OS·주소·소스 패키지 `Package`), `INTERVAL_SECS`(6시간) |
| `heartbeat.rs` | `Heartbeat`(에이전트 생존 신호, `response` = 대응 기능 켜짐), `INTERVAL_SECS`(60), `STALE_SECS`(180) |
| `module.rs` | 모듈 트레이트 (`Source` 등) |
| `bus.rs` | 모듈 간 메시지 버스 |
| `config.rs` / `error.rs` | 설정, 공용 오류 |
| `winxml.rs` | Windows 이벤트 XML 스캐너: `between/element/attr/event_data/unescape` (서버 파서·Sigma 필드가 공유) |

### vigil-agent/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `main.rs` | 진입점, `Args`(`--config`, `--service`), `run(config, shutdown)`, `make_source()` |
| `service.rs` | Windows 서비스 모드: SCM 등록·중지 처리, `agent.log` 파일 로그 (Windows 전용) |
| `config.rs` | `AgentConfig`, `[server]`, `[batch]`, `[spool]`, `[response]`(`enabled`·`never_block`·`max_block_secs`), `[inventory]`(`enabled`, 기본 켜짐), `[[source]]`(`path` 또는 `channel`+`event_ids`) |
| `respond.rs` | SOAR 명령: 10초마다 `POST /api/v1/agent/poll`(결과 보고 + 명령 받기), 로컬 정책 `allowed()`(만료·다른 에이전트·서버 주소·`never_block`·최대 시간·지원 동작) |
| `inventory.rs` | 취약점용 패키지 목록: 30초 뒤 첫 전송, 6시간마다 `POST /api/v1/agent/inventory`, `dpkg-query`(설치된 소스 패키지)·`/etc/os-release`·`hostname -I`, dpkg 없으면 종료 |
| `firewall.rs` | Linux nftables: 테이블 `inet vigil`, 집합 `block4/block6`(timeout → 커널이 자동 해제), `block()`/`unblock()`. 그 외 OS는 거부 |
| `tail.rs` | `FileTail`: 파일 추적, 회전 처리 (unix/비unix 분기) |
| `winlog.rs` | `WinEventLog`: `EvtQuery`로 채널 폴링, `EventRecordID` 위치 저장, XML 렌더 (Windows 전용, 그 외는 오류) |
| `shipper.rs` | `Shipper`: 배치 → `POST /api/v1/ingest` (gzip NDJSON), 재시도, `http_client()`(CA·mTLS, 하트비트와 공유) |
| `heartbeat.rs` | 1분마다 `POST /api/v1/heartbeat` (버전·OS·수집 dataset·스풀 대기 수), 실패는 장애당 한 번만 경고 |
| `spool.rs` | 전송 실패 배치 디스크 보관 |
| `state.rs` | agent_id·오프셋 저장 |
| `host.rs` | 호스트명 |

### vigil-server/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `main.rs` | 진입점, `VIGIL_LISTEN`·`VIGIL_PG_URL`·`VIGIL_CH_*`·`VIGIL_ADMIN_*`·`VIGIL_RULES_DIR` 환경 변수, `router()`(로그인 필요 / 공개 경로 분리) |
| `auth.rs` | 로그인·로그아웃·세션 쿠키(`vigil_session`, 토큰 SHA-256만 저장), `require_auth` 미들웨어 → `CurrentUser`, `need(Role)`, `Lockout`(5회/15분 → 5분 차단), 계정 API, `bootstrap()`(첫 관리자), 세션 정리 |
| `soar.rs` | SOAR: `Soar`(플레이북 + `Guard`, `reload()`), `on_new_alerts()`(새 알림 → 제안, 중복 제외, 이력), API `list/approve/decline/release/playbooks/reload`, 에이전트 `poll`(결과 기록 → 만료 처리 → 명령 전달) |
| `vuln/mod.rs` | 취약점: `Vulns`(OSV 조회 → 바뀐 권고만 다시 받기 → `host_vulns` 교체 → KEV(하루 캐시)·EPSS 갱신, 매시간 확인해 하루 지난 호스트 재조회 `rescan_due`, `VIGIL_VULN_ONLINE`), `HostIndex`(호스트·주소 → CVE·KEV·패키지별 최고 CVSS), `risk_for()`(위험도 취약점 항목 점수·이유) |
| `vuln/api.rs` | 취약점 API: 에이전트 `inventory`, `list`(호스트·취약점 + 관련 이벤트·처리 상황), `for_event`(이벤트의 관련 취약점), `rescan`. 연결 규칙 `links()`/`relate()`(`cve`·`service`) |
| `rules.rs` | Aegis API: `list`(룰 + 켜짐 + 숫자), `detail`(YAML·최근 알림), `patch`(켜기·끄기, 관리자), `reload`(관리자), `test`(저장 로그 id 또는 원본 줄 × 룰 하나/초안/전체 → 조건별 추적). 실제 로그 줄 테스트 |
| `ingest.rs` | `ingest()`: gzip NDJSON → `RawLog` 검증, 4xx/2xx 규칙 |
| `parse/mod.rs` | `normalize()`: `RawLog` → `LogRecord`, BOM 제거, 못 읽은 줄도 보관 |
| `parse/linux_auth.rs` | auth.log: syslog 머리(RFC3339/고전), sshd 실패·성공, sudo |
| `parse/suricata.rs` | Suricata eve.json: 공통 5-튜플·flow_id, alert(서명·심각도·MITRE), dns, http, tls, ssh, flow |
| `parse/windows.rs` | Windows 이벤트 XML: 4624/4625 로그온, 4688 프로세스, 4720/4732/4740 계정, 1102 로그 삭제 |
| `state.rs` | `AppState`: `Store` + `rules` + 탐지 파이프라인(`Detector` 4개: 무차별 대입 2, Suricata, Sigma → 꺼진 룰 알림은 버림, `EventGrouper`) + `soar` + `vulns`(알림마다 취약점 위험도 점수, 오르면 이력 `Enriched`), 새 알림은 저장 뒤 SOAR로, `ingest()`(로그 저장 실패 시 503, 생성·알림 추가 이력), `apply_to_event()`, 시작 시 열린 이벤트 복원 |
| `agents.rs` | `heartbeat()` 저장, `agents()`: 하트비트 기준 상태 `online/offline/no_heartbeat` + 마지막 로그 시각 |
| `ai.rs` | `POST /api/v1/events/{id}/ai-analysis`: 문맥 → 가명 → Claude → 복원 → 이력(`AiAnalysis`), 보낸 내용·대응표 반환. 키 없으면 503 |
| `triage.rs` | 이벤트 처리: `patch_event`(상태·담당자·판정, 종료엔 판정 필수, 담당자는 활성 계정), `add_note`, 작업자 = 로그인 계정, 분석가 이상 |
| `web.rs` | `with_ui()`: `web/dist`(`VIGIL_WEB_DIR`) 정적 서빙 + SPA 폴백(index.html), `/assets` 장기 캐시, 없는 `/api/*`는 404 |
| `view.rs` | `stats`(+`logs_last_5m`, `version`)`/logs`(q·dataset·user·since·until)`/alerts/alerts_hourly/events/event/event_logs/legacy_page`, `EventView`(위험도 라벨 "40 중간", 출발지/목적지 IP 구분), `event_detail()`(알림·이력 포함), DB 오류 시 503 |
| `page.html` | 예전 확인용 화면, `/legacy`에서만 (카드·이벤트·알림·호스트·로그+필터, 이벤트 상세·처리 패널, AI로 분석하기 버튼·결과·보낸 내용), `include_str!` |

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
| `catalog.rs` | 전체 룰 목록 `RuleInfo`(내장 3개 + Sigma), `catalog_id()`(Suricata `suricata-*` → `vigil-suricata`), `RuleSwitch`(꺼진 룰), `Rules`(룰 세트 + 스위치, `reload()`) |
| `sigma/fields.rs` | `fields()`: 로그 → 룰이 보는 JSON (ECS 경로 + 라벨 + Windows `EventID`·EventData·`Image`), `EventSource`(logsource product/service/category) |
| `sigma/rules.rs` | `RuleSet::load_dir()`(파일별 오류 수집, id 중복 거름), `parse_rules()`(초안), `SigmaRule::matches()`, `explain()`(조건별 추적) |
| `sigma/detector.rs` | `SigmaDetector`: 켜진 룰만 실행, 같은 룰+출발지(또는 호스트) 5분은 한 알림으로 갱신 |
| `lib.rs` | 모듈 선언, `secs_between()`, 테스트용 `test_log()` |
| `tests/repo_rules.rs` | `rules/sigma` 파일이 오류 없이 읽히는지 |

### vigil-soar/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `playbook.rs` | `PlaybookSet::load_dir()`(파일별 오류 수집, id 중복 거름), `parse()`, `Playbook::matches()`(룰 id, `*` 접두사, `min_level`), `parse_duration()`(1분~1일). 저장소 `playbooks/` 읽기 테스트 |
| `guard.rs` | `Cidr`, `Guard::from_list()`(`VIGIL_SOAR_PROTECT`), `check()`, `never_blockable()`(루프백·멀티캐스트 등). 에이전트도 같이 씀 |
| `propose.rs` | `propose()`: 알림 → `Decision::Propose`(출발지 IP 차단) 또는 `Skip`(출발지 없음·보호 주소) |

### vigil-vuln/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `lib.rs` | `http()`, `Error`, 내부 `json()` |
| `osv.rs` | `query()` → `Hit`(id·modified)(querybatch, 1000개씩, USN 제외, 다음 페이지 3번까지), `advisory()`/`parse()` → `Advisory`(CVE·요약·배포판 우선순위·CVSS·패키지별 수정 버전) |
| `intel.rs` | `kev()`/`parse_kev()`(CISA KEV), `epss()`/`parse_epss()`(FIRST EPSS, 80개씩) |
| `cvss.rs` | `base_score()`: CVSS 3.x 벡터 → 기본 점수 |
| `ecosystem.rs` | `osv_ecosystem()`(ubuntu 24.04 → `Ubuntu:24.04:LTS`, debian), `skipped()`(커널 패키지 제외) |
| `link.rs` | `cves_in()`(알림 글의 CVE), `service_packages()`(SSH → openssh 등), `points`(CVE 일치 10·KEV 6·서비스 치명 4) |

### vigil-store
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `src/lib.rs` | `Store::connect()`(마이그레이션·DDL 적용), `StoreConfig`, `StoreError` |
| `src/logs.rs` | ClickHouse `logs`: `insert_logs()`, `logs(LogFilter)`(정확 일치 + 원본 부분 문자열 + 시간 범위), `logs_by_ids()`, `log_stats()` |
| `src/auth.rs` | PostgreSQL `users`·`sessions`·`auth_audit`: `Role`, `User`, `create_user/update_user/user_for_login`, `session_user/touch/delete`, `audit/audit_log` |
| `src/rules.rs` | PostgreSQL `rule_settings`: `disabled_rules()`, `set_rule_enabled()`, `rule_stats()`(7일 알림·30일 종료/오탐), `rule_alerts()` |
| `src/actions.rs` | PostgreSQL `response_actions`(= 명령 대기열): `ActionRecord`(`in_force()`, `expires_at()`), `insert_action`, `action_open`(중복 확인), `actions`, `decide_action`, `expire_actions`, `take_commands`, `finish_action`(차단이면 `active_until`), `mark_released`. 상태 변경은 `WHERE status = …`로 한 번만 |
| `src/vulns.rs` | PostgreSQL 취약점: `save_inventory`, `inventories/inventory`, `host_packages`, `scan_finished`, `current_advisories`(OSV `modified`와 비교)·`save_advisory`·`advisory_fixes`, `replace_host_vulns`, `fresh_intel`·`save_intel`, `host_vulns()` → `HostVuln`(KEV·CVSS 순) |
| `src/agents.rs` | PostgreSQL `agents`: `record_heartbeat()`(업서트), `agents()` → `AgentRecord` |
| `src/meta.rs` | PostgreSQL: `save_event/save_alert`(업서트), `update_event()`, `add_activity/activities`, `alerts/events/event`, `recent_open_events()`, `alerts_per_hour()`, `meta_counts()` |
| `schema/clickhouse.sql` | `logs` 테이블 (MergeTree, 일 파티션, TTL) |
| `migrations/0001_alerts_events.sql` | `events`, `alerts` 테이블 (sqlx 마이그레이션) |
| `migrations/0002_event_activities.sql` | `event_activities` 이력 테이블 |
| `migrations/0003_agents.sql` | `agents` 에이전트 목록·마지막 하트비트 |
| `migrations/0004_auth.sql` | `users`(argon2id), `sessions`(토큰 해시), `auth_audit` |
| `migrations/0005_rule_settings.sql` | `rule_settings`(바뀐 룰만 저장, 없으면 켜짐), `alerts(rule_id)` 인덱스 |
| `migrations/0007_vulns.sql` | `host_inventory`, `host_packages`, `advisories`(OSV 캐시), `host_vulns`, `cve_intel`(KEV·EPSS) |
| `migrations/0006_response_actions.sql` | `response_actions`(제안 → 승인/거절 → 전달 → 결과, 차단 종료·해제 시각), `agents.response` |

### web/src
| 파일 | 용도 · 핵심 심볼 |
|---|---|
| `main.tsx` | 폰트(@fontsource) 로드, QueryClient·Router 마운트 |
| `router.tsx` | 라우트 트리(`/login` + 레이아웃 `_app` 아래 화면들), 검색 파라미터 타입 |
| `styles.css` | 라이트/다크 CSS 변수 → Tailwind 색 이름(`bg-surface`, `text-muted` …), `.card/.ctl/.btn` |
| `api/types.ts` · `client.ts` | 서버 JSON 타입, `api.*` 호출, `ApiError`(network/http) |
| `api/queries.ts` · `queryClient.ts` | 쿼리 키·폴링(`POLL_MS` 5초)·변경 훅 |
| `api/connection.ts` | 연속 실패 수 추적, 3회부터 "연결 끊김" (`FAIL_THRESHOLD`) |
| `lib/format.ts` | 시간·위험도 라벨(`severityOf`)·한국어 라벨 |
| `lib/theme.ts` · `useNow.ts` | 테마(`vigil-theme`), 현재 시각 |
| `lib/session.tsx` | `UserContext`, `useUser()`, `hasRole()`, `roleKo` |
| `components/AuthGate.tsx` | `/auth/me` 확인, 401이면 `/login?redirect=`로 전체 이동 |
| `components/Sidebar.tsx` | 메뉴 그룹, 테마 토글, 에이전트·수집 상태 카드 |
| `components/Layout.tsx` | `Layout`, `PageHeader`, `Page` |
| `components/Entity.tsx` | 엔터티 피벗 메뉴(로그 검색·관련 이벤트·복사), `EntityList` |
| `components/LogTable.tsx` | 로그 표 + 행 펼침(파싱 필드·원본, "이 로그로 룰 테스트") |
| `components/Chips.tsx` · `States.tsx` · `Tabs.tsx` · `Echart.tsx` · `RefreshIndicator.tsx` · `Logo.tsx` | 공용 표시 요소 |
| `pages/Overview.tsx` (+`overview/AlertTrend.tsx`, `overview/SoarCard.tsx`) | 보안 개요: 처리할 일, 수집 상태(에이전트 = 하트비트, 수집원 = 마지막 로그), 대응 조치 카드(승인 대기·차단 중·실패), 시간별 알림 차트(지연 로드) |
| `pages/Events.tsx` | 이벤트 목록·필터(상태·위험도·담당자 선택(전체·없음·내 담당·계정별)·엔터티·대응 조치 있음), `FilterChip` |
| `pages/EventDetail.tsx` + `pages/event/*` | 상세 4탭: 개요(`TriageCard`, `NotesCard`, `AiPanel`), 알림, 로그, 이력 |
| `pages/LogSearch.tsx` | 로그 검색(문자열·기간·호스트·소스·동작·IP·사용자) |
| `pages/Login.tsx` | 로그인 화면 |
| `pages/Aegis.tsx` | Aegis 룰 목록(`/aegis`): 수준·출처·켜짐 필터, 7일 알림, 오탐률, 켜기 스위치, 룰 다시 읽기 |
| `pages/aegis/RuleDetail.tsx` · `RuleTest.tsx` | 룰 상세(`/aegis/rules/$ruleId`: 정보·YAML·최근 알림), 룰 테스트(`/aegis/test?log=&rule=`: 원본 줄/저장 로그 × 전체/하나/초안) |
| `pages/aegis/Trace.tsx` · `Switch.tsx` · `labels.ts` · `samples.ts` | 조건 추적 트리, 켜기 스위치(관리자), 한국어 라벨·오탐률, 예시 로그 |
| `pages/Soar.tsx` | SOAR 승인·실행(`/soar`): 승인 대기, 차단 중, 기록 표, 플레이북 목록·보호 주소, 에이전트 대응 기능 켜짐 여부 |
| `pages/soar/ActionItem.tsx` · `labels.ts` | 조치 하나(상태·대상·이유·승인/거절/지금 해제 버튼·진행 기록), 상태 한국어·색, 남은 시간 |
| `pages/soar/summary.ts` | 조치 목록 → 요약(`summarize`: 승인 대기·차단 중·24시간 집계), 이벤트별 상태(`byEvent`), `inForceAt` |
| `pages/Vulns.tsx` | 취약점(`/vulns?host=`): 숫자 카드, 호스트 표, 필터(심각도·이벤트 연결·KEV·해결 가능·검색), 취약점 표(관련 이벤트·상태·담당·차단 중) |
| `pages/vulns/parts.tsx` | `CvssChip`, `KevBadge`, `CveLink`, `FixText`, `epssText`, `summaryText`, `whyKo/whyTone` |
| `pages/event/VulnsCard.tsx` | 이벤트 상세 개요의 "관련 취약점" 카드(위험도 구성 아래, 인벤토리 없으면 숨김) |
| `pages/event/ActionsCard.tsx` | 이벤트 상세 개요의 "대응 조치" 카드(없으면 숨김) |
| `pages/Settings.tsx` | 모듈 설정: 모듈 사용 여부 |
| `pages/AccountSettings.tsx` + `pages/settings/*` | 계정 설정(`/account`): 내 계정·비밀번호 변경(`MyAccountCard`), 계정 관리(`AccountsCard`)·인증 기록(`AuditCard`)은 관리자만 |
| `pages/Placeholder.tsx` · `NotFound.tsx` | 준비 중 화면들, 없는 주소 |

## 라우트 (vigil-server)

`(공개)`, `/healthz`, `/legacy`, 정적 파일 외의 `/api/v1/*`는 로그인 세션이 필요합니다(없으면 401).

| 메서드 · 경로 | 처리 |
|---|---|
| `GET /*` (API 외) | 웹 UI (`web/dist`, SPA 폴백) |
| `GET /legacy` | 예전 확인용 HTML |
| `GET /healthz` | `ok` |
| (공개) `POST /api/v1/auth/login` | `auth::login` → 쿠키 |
| `POST /api/v1/auth/logout` · `GET /auth/me` · `POST /auth/password` · `GET /auth/audit`(관리자) | `auth::*` |
| `GET·POST /api/v1/users`, `PATCH /api/v1/users/{id}`(관리자) | `auth::list_users/create_user/patch_user` |
| (공개) `POST /api/v1/ingest` | `ingest::ingest` |
| (공개) `POST /api/v1/heartbeat` | `agents::heartbeat` (204) |
| `GET /api/v1/agents` | `agents::agents` (하트비트 기준 상태) |
| `GET /api/v1/rules` · `GET /api/v1/rules/{id}` | `rules::list/detail` |
| `PATCH /api/v1/rules/{id}` (`enabled`) · `POST /api/v1/rules/reload` (관리자) | `rules::patch/reload` |
| `POST /api/v1/rules/test` (`log_id` 또는 `source`+`line`, `rule_id`/`yaml`) | `rules::test` |
| `GET /api/v1/actions?event=&limit=` | `soar::list` (조치, `label`·`in_force` 포함) |
| `POST /api/v1/actions/{id}/approve` · `/decline`(`note`) · `/release` (분석가 이상) | `soar::approve/decline/release` |
| `GET /api/v1/playbooks` · `POST /api/v1/playbooks/reload` (관리자) | `soar::playbooks/reload` |
| (공개) `POST /api/v1/agent/poll` | `soar::poll` (`AgentPoll` → `PollReply`) |
| (공개) `POST /api/v1/agent/inventory` | `vuln::api::inventory` (`Inventory`, 202 → 백그라운드 조회) |
| `GET /api/v1/vulns` · `POST /api/v1/vulns/rescan` (분석가 이상, 204) | `vuln::api::list/rescan` |
| `GET /api/v1/events/{id}/vulns` | `vuln::api::for_event` |
| `GET /api/v1/stats` | `view::stats` |
| `GET /api/v1/logs?limit=N&q=&action=&source_ip=&host=&dataset=&user=&since=&until=` | `view::logs` (정규화 로그, 최신순, 최대 1000) |
| `GET /api/v1/alerts/hourly?hours=24` | `view::alerts_hourly` (빈 시간은 0) |
| `GET /api/v1/events/{id}/logs` | `view::event_logs` (알림 근거 로그) |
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
| Sigma 룰 추가 | `rules/sigma/<os>/*.yml` (필드는 `rules/README.md`) → 화면 "룰 다시 읽기", 확인은 `/aegis/test` |
| Sigma 필드·logsource 매핑 | `vigil-detect/src/sigma/fields.rs` |
| 내장(임계치) 룰 | `vigil-detect/src/bruteforce.rs`, 목록은 `catalog.rs`의 `BUILTINS`, 등록은 `vigil-server/src/state.rs` |
| 새 로그 형식 파싱 | `vigil-server/src/parse/mod.rs` → 소스별 파일 |
| 이벤트 묶기·위험도 | `vigil-detect/src/group.rs` |
| 이벤트 처리(상태·담당·메모) | `vigil-server/src/triage.rs` |
| SOAR 플레이북 추가 | `playbooks/*.yml` (형식은 `vigil-soar/src/playbook.rs` 머리말) → 화면 "플레이북 다시 읽기" |
| 새 대응 동작(격리 등) | `vigil-common/src/command.rs` → `vigil-soar/src/playbook.rs`·`propose.rs` → `vigil-agent/src/respond.rs`·`firewall.rs` |
| 취약점 조회·연결·점수 | `vigil-vuln/src/osv.rs`·`link.rs` → `vigil-server/src/vuln/mod.rs`(`risk_for`)·`api.rs`(`relate`) → `web/src/pages/Vulns.tsx` |
| 에이전트 대응 켜기 | 호스트 `agent.toml` `[response] enabled = true` (예시 `deploy/linux/agent.toml.example`), 서버 보호 주소 `VIGIL_SOAR_PROTECT` |
| 웹 화면 | `web/src/router.tsx` → `web/src/pages/*`; 개발은 `cd web; npm run dev` (5173 → 7514 프록시) |
| 로그인·권한 | `vigil-server/src/auth.rs`, `vigil-store/src/auth.rs`, `web/src/components/AuthGate.tsx`, 화면은 `web/src/pages/AccountSettings.tsx` |
| 화면용 API 추가 | `vigil-server/src/view.rs` → `web/src/api/client.ts`, `types.ts`, `queries.ts` |
| 에이전트 배포 (Linux) | `deploy/build-agent.ps1` → `deploy/install-agent.ps1 user@<host>` |
| Suricata 센서 설정 | `deploy/linux/suricata/configure.sh <iface> <home_net>` (대상 호스트에서 sudo) |
| 에이전트 배포 (Windows) | `deploy/windows/install-agent.ps1 -Build` (관리자) |
| 기술 결정 확인 | `docs/TECH_STACK.md` |
