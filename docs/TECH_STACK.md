# Algieba Vigil 기술 스택

> 상태: **확정 (2026-12-11)**. 바꿀 때는 이 문서와 설계 문서를 함께 고칩니다.

## 한눈에 보기

| 영역 | 선택 | 상태 |
|---|---|---|
| 언어 | Rust (edition 2024, rustc 1.97) | 확정 |
| 비동기 런타임 | tokio | 확정 |
| 웹 서버 | axum 0.8 | 확정 |
| 내부 메시지 버스 | tokio 채널 (mpsc, broadcast) | 확정 |
| 로그 저장소 | ClickHouse + 공식 `clickhouse` 크레이트 0.15 | 확정 |
| 메타데이터 저장소 | PostgreSQL + `sqlx` | 확정 |
| 탐지 엔진 | `rsigma-eval` + 자체 상관 계층 | 확정 |
| 에이전트 수집 | 자체 에이전트 (Rust) | 확정 |
| 에이전트 → 서버 전송 | HTTPS + gzip NDJSON 배치, mTLS | 확정 |
| AI | Claude API를 `reqwest`로 직접 호출 | 확정 |
| 웹 UI | React + Vite + TypeScript | 확정 |
| UI 라이브러리 | TanStack Router, Query, Table + Tailwind CSS + ECharts | 확정 |
| 인증 | 세션 쿠키 + argon2 로컬 계정 (OIDC는 나중) | 확정 |
| 공통 | serde, toml, tracing, thiserror/anyhow | 확정 |
| 배포·데모 | Docker Compose | 확정 |

## 영역별 선택 이유와 대안

### 언어: Rust
- **이유:** 에이전트는 각 서버에 설치되므로 메모리가 작고 런타임이 없는 단일 바이너리가 유리합니다. 로그 파싱은 처리량이 중요하고, 서버와 에이전트가 같은 타입(`vigil-common`)을 공유할 수 있습니다. 개발자 선호이기도 합니다.
- **대안:**
  - Go: 생산성이 높고 보안 도구 생태계가 넓습니다(Wazuh 일부, Velociraptor). GC가 있지만 실사용엔 문제없습니다.
  - C#/.NET: Windows 이벤트 로그 API 접근이 가장 쉽습니다.
  - Python: 프로토타입은 빠르지만 에이전트 배포와 처리량에서 불리합니다.

### 비동기 런타임: tokio
- **이유:** axum, sqlx, reqwest, clickhouse 크레이트가 모두 tokio 기반이라 사실상 고정입니다.
- **대안:** smol, async-std(개발 중단). 생태계 호환 때문에 고려하지 않습니다.

### 웹 서버: axum 0.8
- **이유:** tokio 팀이 관리하고 tower 미들웨어(타임아웃, 압축, 추적)를 그대로 씁니다. 매크로가 적어 코드가 평범한 Rust 함수로 읽힙니다.
- **대안:**
  - actix-web: 성능과 성숙도는 비슷하지만 자체 런타임 계층이 있어 tower 생태계와 덜 맞습니다.
  - poem: OpenAPI 생성이 내장돼 있지만 사용자층이 작습니다.
  - Rocket: 편하지만 릴리스 주기가 느립니다.

### 내부 메시지 버스: tokio 채널 (확정)
- **이유:** 서버가 한 프로세스이므로 외부 브로커 없이 충분합니다. 토픽(`logs.raw` → `logs.normalized` → `alerts.new` → `alerts.enriched` → `ai.verdict` → `soar.command`)을 트레이트 뒤에 두어 나중에 바꿀 수 있게 합니다.
- **대안:**
  - NATS (JetStream): 서버를 여러 대로 나눌 때 1순위입니다.
  - Kafka, Redpanda: 대규모 SIEM의 표준이지만 1인 개발과 데모에는 과합니다.
- **외부 알림 발송(앱 푸시, Slack, 메일, 웹훅):** 나중에 `vigil-notify` 모듈이 `alerts.enriched`를 구독해 보냅니다. tokio 채널은 메모리에만 있어 서버가 죽으면 사라지므로, 발송 대기열은 PostgreSQL 테이블(아웃박스)에 먼저 쓰고 재시도합니다. 서버를 여러 대로 늘리거나 발송기를 별도 프로세스로 뺄 때 NATS를 도입합니다.

### 로그 저장소: ClickHouse (확정)
- **이유:** 컬럼형이라 "최근 7일 호스트별 알림 수" 같은 집계가 빠르고 압축률이 높습니다. 컨테이너 하나로 돌고, 공식 Rust 클라이언트가 있습니다.
- **대안:**
  - OpenSearch/Elasticsearch: 전문 검색은 더 강하지만 메모리를 많이 쓰고 운영이 무겁습니다.
  - Quickwit: 로그 검색 전용이고 Rust로 작성됐지만 집계 쿼리는 ClickHouse보다 약합니다.
  - Grafana Loki: 저렴하지만 필드 단위 질의가 약해 탐지·보고서에 맞지 않습니다.
  - TimescaleDB: Postgres 하나로 끝낼 수 있지만 로그 규모가 커지면 불리합니다.

### 메타데이터 저장소: PostgreSQL + sqlx (확정)
- **이유:** 알림, 이벤트, 플레이북 실행, Aegis 버전처럼 관계와 트랜잭션이 필요한 데이터입니다. sqlx는 컴파일 시점에 SQL을 검증하고 마이그레이션 도구가 내장돼 있습니다.
- **대안:**
  - SeaORM: ORM이 편하지만 복잡한 쿼리에서 추상화가 걸립니다.
  - Diesel: 타입 안전성이 강하지만 비동기 지원이 별도 크레이트입니다.
  - SQLite: 데모는 간단하지만 동시 쓰기와 운영 환경에서 한계가 있습니다.

### 탐지 엔진: `rsigma-eval` + 자체 상관 계층 (확정)
- **이유:** Sigma 룰 문법(필드 수정자, 조건식)을 직접 구현하면 몇 주가 듭니다. rsigma는 파서, 평가기, 상관 룰, 처리 파이프라인을 갖춘 MIT 라이브러리입니다. 다만 2026년 2월에 시작한 젊은 프로젝트라 `vigil-detect`의 `Detector` 트레이트 뒤에 숨겨 교체할 수 있게 합니다. 임계치·순서 룰과 위험 점수는 제품 고유 로직이라 자체 구현합니다.
- **대안:**
  - `sigma-rust` (Apache-2.0/MIT): 필드 수정자를 거의 다 지원하고 테스트가 탄탄하지만 상관 룰이 없습니다.
  - 직접 구현: 학습 가치는 크지만 0~1단계 일정이 밀립니다.
  - 외부 엔진(Chainsaw, Hayabusa): Windows 이벤트 로그 전용 CLI라 스트림에 붙이기 어렵습니다.

### 에이전트 수집: 자체 에이전트 (확정)
- **이유:** 에이전트는 수집뿐 아니라 SOAR의 대응 명령(차단, 격리)도 실행해야 하고, 포트폴리오에서 보여줄 핵심 부분입니다.
- **사용할 크레이트:**
  - Windows: `windows` (EvtSubscribe, 이벤트 로그 구독)
  - Linux: journald는 `journalctl -o json -f` 출력 읽기부터 시작하고, 파일(auth.log, eve.json)은 `notify`와 자체 tail
- **대안:**
  - Vector 또는 Fluent Bit로 수집하고 에이전트는 대응만 맡기기: 수집 품질은 바로 좋아지지만 설치물이 두 개가 됩니다. 일정이 밀리면 꺼낼 비상 카드입니다.
  - Elastic Agent, Wazuh agent: 완성도는 높지만 제품을 직접 만든다는 의미가 사라집니다.

### 에이전트 → 서버 전송: HTTPS + gzip NDJSON 배치, mTLS (확정)
- **이유:** axum에 엔드포인트 하나로 끝나고, curl로 바로 테스트할 수 있습니다. 서버가 응답하지 않으면 에이전트가 로컬 디스크에 쌓아두었다가 다시 보냅니다. 인증서로 에이전트를 식별합니다.
- **대안:**
  - gRPC (tonic): 스키마와 양방향 스트림이 장점이지만 디버깅과 프록시 통과가 번거롭습니다. 대응 명령 푸시가 필요해지면 재검토합니다.
  - syslog (RFC 5424): 방화벽 같은 에이전트 없는 장비용으로는 따로 받을 예정입니다.
  - WebSocket: 대응 명령을 즉시 보내기 좋지만 연결 관리가 필요합니다. 1단계는 에이전트가 주기적으로 명령을 가져가는 방식으로 시작합니다.

### AI: Claude API를 `reqwest`로 직접 호출 (확정)
- **이유:** Anthropic의 공식 Rust SDK가 없습니다. 호출하는 기능이 Messages API 하나이므로 `vigil-ai` 안에 얇은 클라이언트를 직접 둡니다. 호출 전에 항상 Prompt 모듈이 가명 처리를 합니다.
- **대안:** 커뮤니티 Rust 크레이트는 API 변경을 따라가지 못할 위험이 있어 쓰지 않습니다.

### 웹 UI: React + Vite + TypeScript (확정)
- **이유:** 보안 제품 UI에 필요한 테이블, 차트, 폼 라이브러리가 가장 많고 유지보수 인력도 가장 흔합니다. 빌드 결과는 정적 파일이라 axum이 함께 서빙합니다.
- **대안:**
  - SvelteKit: 코드가 짧고 빠르지만 생태계가 작습니다(이전 논의에서 React로 결정).
  - Leptos, Dioxus (Rust 프론트엔드): 언어를 통일할 수 있지만 차트·테이블 라이브러리가 부족합니다.
  - htmx + 서버 템플릿: 단순하지만 대시보드의 상호작용이 늘어나면 한계가 옵니다.

### UI 라이브러리 (확정)
| 용도 | 선택 | 대안 | 이유 |
|---|---|---|---|
| 라우팅 | TanStack Router | React Router | 검색 조건을 URL 쿼리에 타입 안전하게 담기 쉬워 엔터티 연결 링크와 잘 맞습니다 |
| 서버 데이터 | TanStack Query | SWR | 캐시, 재시도, 폴링(승인 대기 갱신)이 내장돼 있습니다 |
| 테이블 | TanStack Table | AG Grid | 헤드리스라 디자인을 그대로 쓸 수 있고 라이선스 걱정이 없습니다 |
| 스타일 | Tailwind CSS + CSS 변수 테마 | shadcn/ui, CSS Modules | 프로토타입의 라이트/다크 변수 구조를 그대로 옮깁니다. 필요하면 shadcn 컴포넌트를 골라 씁니다 |
| 차트 | Apache ECharts | Recharts, uPlot | 수만 개 점의 시계열과 히트맵을 캔버스로 그립니다 |

### 인증: 세션 쿠키 + argon2 로컬 계정 (확정)
- **이유:** 단일 서버 웹 UI에는 HttpOnly 세션 쿠키가 가장 단순하고 안전합니다. 비밀번호는 argon2로 해시합니다.
- **대안:** JWT(탈취 시 폐기가 어려움), OIDC/SSO(기업 도입 시 추가 예정).

### 공통 라이브러리 (확정)
- 직렬화: `serde`, `serde_json`
- 설정: `toml` (`vigil.toml`)
- 로깅과 추적: `tracing`, `tracing-subscriber`
- 오류: 라이브러리 크레이트는 `thiserror`, 실행 파일은 `anyhow`
- 시간: `jiff` (대안 `chrono`)

### 배포·데모: Docker Compose (확정)
- 서버, ClickHouse, PostgreSQL, 데모용 공격 대상 VM 대신 컨테이너를 한 번에 띄웁니다.
- 에이전트는 도커가 아니라 호스트에 직접 설치하는 단일 바이너리입니다. Linux는 systemd 서비스(.deb/.rpm), Windows는 Windows 서비스(.msi). 컨테이너로 돌리면 Windows 이벤트 로그를 읽을 수 없고, Linux에서도 대응 명령을 위해 `--privileged`와 호스트 네트워크·PID를 열어야 해 격리 의미가 없습니다. 데모에서만 공격 대상 컨테이너 안에 에이전트를 함께 넣고, Suricata 센서도 컨테이너로 띄웁니다.
- 테스트 환경과 공개 여부는 나중에 정합니다.

## 라이선스 메모
- Vigil은 MIT로 시작합니다(`Cargo.toml` 기준).
- Suricata는 GPLv2라 링크하지 않고 별도 프로세스로만 연동합니다.
- rsigma는 MIT, sigma-rust는 Apache-2.0/MIT라 문제없습니다.

## 참고한 자료
- axum 0.8.9: https://docs.rs/crate/axum/latest
- ClickHouse Rust 클라이언트: https://clickhouse.com/docs/integrations/language-clients/rust
- rsigma: https://lib.rs/crates/rsigma
- sigma-rust: https://docs.rs/crate/sigma-rust/latest
- TanStack Router: https://www.mintlify.com/TanStack/router/router/installation
