# Algieba Vigil

Rust로 만든 SIEM + AI 분석 + SOAR 통합 플랫폼입니다. (Algieba: 제품군 이름, Vigil: 제품 이름)

- 수집: Windows 이벤트 로그, Linux(journald, auth.log), Suricata EVE JSON
- 탐지: Sigma 룰 기반 실시간 탐지
- AI 분석 (Claude): Prompt(마스킹 게이트웨이), Loupe(대량 로그 정밀 분석), Scout(자율 위협 헌팅)
- 대응: SOAR 플레이북, Aegis(룰/플레이북 레지스트리와 승인 관리)
- 취약점: 알림에 CVE 정보(CVSS, KEV, EPSS) 보강, 이후 자산 취약점 매칭

## 워크스페이스 구조

| 크레이트 | 역할 |
|---|---|
| `vigil-common` | 공통 이벤트 스키마(ECS 기반), 설정, 오류 타입 |
| `vigil-agent` | 엔드포인트 수집 에이전트 (Windows / Linux / Suricata) |
| `vigil-server` | axum 서버: 수집 API, REST API, 파이프라인 조립 |
| `vigil-store` | ClickHouse(이벤트) + PostgreSQL(메타데이터) 접근 계층 |
| `vigil-detect` | Sigma 룰 컴파일 및 스트리밍 매칭, 상관 분석 |
| `vigil-ai` | Claude 클라이언트, Prompt / Loupe / Scout |
| `vigil-soar` | 플레이북 실행 엔진, Aegis 레지스트리, 대응 액션 |
| `vigil-vuln` | 취약점(CVE) 보강: NVD, CISA KEV, EPSS. 이후 자산 취약점 매칭 |

설계 문서: `docs/` 참고.
