// 모듈 설정: my account, account management and auth log (admin), modules.

import { useStats } from "../api/queries";
import { Page, PageHeader } from "../components/Layout";
import { Card } from "../components/States";
import { hasRole, useUser } from "../lib/session";
import { AccountsCard } from "./settings/AccountsCard";
import { AuditCard } from "./settings/AuditCard";
import { MyAccountCard } from "./settings/MyAccountCard";

export function SettingsPage() {
  const me = useUser();
  const admin = hasRole(me, "admin");
  const { data } = useStats();

  return (
    <>
      <PageHeader title="모듈 설정" desc="계정과 모듈 구성" />
      <Page>
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
          <div className="space-y-5">
            <MyAccountCard />
            <Card title="모듈">
              <ul className="space-y-2 text-[13.5px]">
                {(
                  [
                    ["수집·파싱 (Linux, Windows, Suricata)", true],
                    ["탐지·이벤트 묶기", true],
                    ["Prompt (가명 처리) + AI 분석", true],
                    ["로그인·계정", true],
                    ["SOAR", false],
                    ["Scout 헌팅", false],
                    ["취약점 (CVE)", false],
                  ] as const
                ).map(([label, on]) => (
                  <li key={label} className="flex items-center justify-between">
                    <span className="text-fg-2">{label}</span>
                    <span className={`text-xs font-medium ${on ? "text-success" : "text-faint"}`}>{on ? "사용 중" : "준비 중"}</span>
                  </li>
                ))}
              </ul>
              {data && <p className="mt-4 font-mono text-[11px] text-faint">vigil-server v{data.version}</p>}
            </Card>
          </div>
          <div className="space-y-5">
            {admin ? (
              <>
                <AccountsCard />
                <AuditCard />
              </>
            ) : (
              <Card title="계정 관리">
                <p className="text-[13px] text-muted">계정 추가와 권한 변경은 관리자만 할 수 있습니다.</p>
              </Card>
            )}
          </div>
        </div>
      </Page>
    </>
  );
}
