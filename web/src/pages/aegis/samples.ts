// Sample log lines for the rule tester, one set per source kind. Made-up
// hosts, users and addresses.

import type { LogSourceKind } from "../../api/types";

export const sourceKo: Record<LogSourceKind, string> = {
  linux_auth_log: "Linux auth.log",
  windows_event_log: "Windows 이벤트 (XML)",
  suricata_eve: "Suricata eve.json",
};

const win = (id: string, data: string) =>
  `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>${id}</EventID><TimeCreated SystemTime='2026-12-12T01:20:00.000Z'/><EventRecordID>1001</EventRecordID><Channel>Security</Channel><Computer>WS-07</Computer></System><EventData>${data}</EventData></Event>`;

export const samples: Record<LogSourceKind, { label: string; line: string }[]> = {
  linux_auth_log: [
    { label: "sudo로 bash", line: "2026-12-12T01:12:40.120000+09:00 web-01 sudo:  devops : TTY=pts/0 ; PWD=/home/devops ; USER=root ; COMMAND=/bin/bash" },
    { label: "sudo로 apt", line: "2026-12-12T01:14:55.300000+09:00 web-01 sudo:  devops : TTY=pts/1 ; PWD=/home/devops ; USER=root ; COMMAND=/usr/bin/apt update" },
    { label: "계정 생성", line: "2026-12-12T01:15:10.000000+09:00 web-01 useradd[2210]: new user: name=svc-backup, UID=1002, GID=1002, home=/home/svc-backup, shell=/bin/bash, from=/dev/pts/0" },
    { label: "sudo 그룹 추가", line: "2026-12-12T01:15:20.000000+09:00 web-01 usermod[2215]: add 'svc-backup' to group 'sudo'" },
    { label: "root SSH 성공", line: "2026-12-12T01:16:02.000000+09:00 web-01 sshd[2301]: Accepted password for root from 198.51.100.23 port 51544 ssh2" },
  ],
  windows_event_log: [
    {
      label: "인코딩 PowerShell",
      line: win("4688", "<Data Name='SubjectUserName'>kim</Data><Data Name='SubjectDomainName'>CORP</Data><Data Name='NewProcessId'>0x1a2c</Data><Data Name='NewProcessName'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data><Data Name='CommandLine'>powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=</Data><Data Name='ParentProcessName'>C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE</Data>"),
    },
    {
      label: "whoami",
      line: win("4688", "<Data Name='SubjectUserName'>kim</Data><Data Name='NewProcessName'>C:\\Windows\\System32\\whoami.exe</Data><Data Name='CommandLine'>whoami /priv</Data><Data Name='ParentProcessName'>C:\\Windows\\System32\\cmd.exe</Data>"),
    },
    { label: "보안 로그 삭제", line: win("1102", "<Data Name='SubjectUserName'>kim</Data>") },
    {
      label: "관리자 그룹 추가",
      line: win("4732", "<Data Name='MemberName'>-</Data><Data Name='MemberSid'>S-1-5-21-1-2-3-1009</Data><Data Name='TargetUserName'>Administrators</Data><Data Name='TargetDomainName'>Builtin</Data><Data Name='TargetSid'>S-1-5-32-544</Data><Data Name='SubjectUserName'>kim</Data>"),
    },
    {
      label: "로그온 실패",
      line: win("4625", "<Data Name='TargetUserName'>administrator</Data><Data Name='LogonType'>3</Data><Data Name='IpAddress'>203.0.113.50</Data><Data Name='IpPort'>50122</Data>"),
    },
  ],
  suricata_eve: [
    {
      label: "ET SCAN 알림",
      line: '{"timestamp":"2026-12-12T01:20:11.120000+0900","flow_id":1234,"event_type":"alert","src_ip":"203.0.113.50","src_port":51000,"dest_ip":"10.0.0.5","dest_port":22,"proto":"TCP","alert":{"action":"allowed","gid":1,"signature_id":2001219,"rev":20,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":2}}',
    },
  ],
};
