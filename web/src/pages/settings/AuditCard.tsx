import { useAudit } from "../../api/queries";
import { Card, Empty, ErrorBox, Loading } from "../../components/States";
import { dateTime } from "../../lib/format";

const kindKo: Record<string, string> = {
  login_ok: "로그인",
  login_failed: "로그인 실패",
  login_locked: "로그인 차단",
  logout: "로그아웃",
  password_changed: "비밀번호 변경",
  password_reset: "비밀번호 초기화",
  user_created: "계정 생성",
  user_updated: "계정 변경",
  bootstrap: "첫 관리자 생성",
};

const bad = new Set(["login_failed", "login_locked"]);

export function AuditCard() {
  const audit = useAudit(true);
  return (
    <Card title="인증 기록 (최근 200건)" bodyClass="">
      {audit.isPending ? (
        <Loading />
      ) : audit.error ? (
        <div className="p-4">
          <ErrorBox error={audit.error} />
        </div>
      ) : (audit.data ?? []).length === 0 ? (
        <Empty title="기록이 없습니다" />
      ) : (
        <div className="max-h-96 overflow-auto">
          <table className="w-full text-[13px]">
            <thead className="sticky top-0 bg-surface">
              <tr>
                <th className="th">시각</th>
                <th className="th">종류</th>
                <th className="th">계정</th>
                <th className="th">작업자</th>
                <th className="th">IP</th>
                <th className="th">내용</th>
              </tr>
            </thead>
            <tbody>
              {audit.data?.map((a, i) => (
                <tr key={`${a.at}-${i}`}>
                  <td className="td num whitespace-nowrap text-muted">{dateTime(a.at)}</td>
                  <td className={`td whitespace-nowrap font-medium ${bad.has(a.kind) ? "text-danger" : "text-fg-2"}`}>{kindKo[a.kind] ?? a.kind}</td>
                  <td className="td font-mono text-[12px]">{a.login}</td>
                  <td className="td font-mono text-[12px] text-muted">{a.actor === a.login ? "" : a.actor}</td>
                  <td className="td font-mono text-[12px] text-muted">{a.ip}</td>
                  <td className="td max-w-64 truncate text-muted" title={a.detail}>{a.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
