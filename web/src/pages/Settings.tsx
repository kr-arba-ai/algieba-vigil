// 모듈 설정: which modules are on. Toggles come with the module registry.

import { useStats } from "../api/queries";
import { Page, PageHeader } from "../components/Layout";
import { Card } from "../components/States";

const modules = [
  ["수집·파싱", "Linux 인증, Windows 이벤트, Suricata", true],
  ["탐지·이벤트 묶기", "임계치·순서 룰, 30분 창으로 이벤트 생성", true],
  ["Aegis 룰", "Sigma 룰 파일(rules/sigma), 켜기·끄기, 룰 테스트", true],
  ["SOAR 승인·실행", "플레이북(playbooks/) 제안 → 분석가 승인 → 에이전트가 IP 차단(nftables)", true],
  ["Prompt + AI 분석", "가명 처리 후 Claude로 이벤트 판정", true],
  ["Scout 헌팅", "AI 가설 기반 로그 탐색", false],
  ["취약점 (CVE)", "에이전트 패키지 목록 → OSV 조회, CISA KEV·EPSS, 이벤트 연결과 위험도 가산", true],
] as const;

export function SettingsPage() {
  const { data } = useStats();
  return (
    <>
      <PageHeader title="모듈 설정" desc="켜져 있는 모듈과 준비 중인 모듈" />
      <Page>
        <Card title="모듈" className="max-w-3xl">
          <ul className="divide-y divide-line">
            {modules.map(([label, desc, on]) => (
              <li key={label} className="flex items-center justify-between gap-4 py-3 first:pt-0 last:pb-0">
                <div>
                  <div className="text-[13.5px] font-medium text-fg">{label}</div>
                  <div className="text-xs text-muted">{desc}</div>
                </div>
                <span className={`shrink-0 text-xs font-medium ${on ? "text-success" : "text-faint"}`}>{on ? "사용 중" : "준비 중"}</span>
              </li>
            ))}
          </ul>
          {data && <p className="mt-4 font-mono text-[11px] text-faint">vigil-server v{data.version}</p>}
        </Card>
      </Page>
    </>
  );
}
