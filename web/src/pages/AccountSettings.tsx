// 계정 설정: my account and password; for admins, account management and
// the auth log.

import { Page, PageHeader } from "../components/Layout";
import { Card } from "../components/States";
import { hasRole, useUser } from "../lib/session";
import { AccountsCard } from "./settings/AccountsCard";
import { AuditCard } from "./settings/AuditCard";
import { MyAccountCard } from "./settings/MyAccountCard";

export function AccountSettingsPage() {
  const admin = hasRole(useUser(), "admin");
  return (
    <>
      <PageHeader title="계정 설정" desc={admin ? "내 계정, 사용자 계정과 권한, 인증 기록" : "내 계정과 비밀번호"} />
      <Page>
        <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
          <div>
            <MyAccountCard />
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
