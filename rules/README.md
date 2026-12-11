# Aegis 룰

`sigma/` 아래의 `*.yml`은 [Sigma](https://sigmahq.io/) 형식 탐지 룰입니다. 서버가 시작할 때 전부 읽고, 화면의 "룰 다시 읽기"로 다시 읽습니다. 위치는 `VIGIL_RULES_DIR`(기본 `rules/sigma`)로 바꿉니다.

- 파일 하나에 룰 하나(`---`로 여러 개도 가능). `id`가 없으면 `sigma-<파일명>`.
- 필드 이름:
  - 모든 로그: 정규화 필드(`event.action`, `user.name`, `source.ip`, `process.name`, `process.command_line` 등). `keywords:`는 원본 줄까지 검색합니다.
  - Windows: `EventID`, `Channel`, `<EventData>`의 모든 필드(`TargetUserName`, `LogonType` 등), 4688은 `Image`·`ParentImage`·`CommandLine`도.
- `logsource`: Linux는 `product: linux`, `service: auth`(또는 프로그램 이름 `sshd`, `sudo` 등). Windows는 `product: windows`, `service: security`, 4688은 `category: process_creation`.
- SigmaHQ 공개 룰도 그대로 넣을 수 있습니다. 위 필드를 쓰는 룰만 실제로 맞습니다.
- 상관 룰(`correlation:`)은 아직 읽지 않습니다. 임계치 룰(무차별 대입)은 서버에 내장되어 있습니다.
- Windows 4688의 명령줄은 그룹 정책 "프로세스 만들기 이벤트에 명령줄 포함"을 켜야 기록됩니다.
