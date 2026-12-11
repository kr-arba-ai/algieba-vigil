import { type FormEvent, useState } from "react";
import { useChangePassword } from "../../api/queries";
import { Card, ErrorBox } from "../../components/States";
import { dateTime } from "../../lib/format";
import { roleKo, useUser } from "../../lib/session";

export const MIN_PASSWORD = 10;

export function MyAccountCard() {
  const me = useUser();
  const change = useChangePassword();
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");

  const mismatch = again !== "" && next !== again;
  const short = next !== "" && next.length < MIN_PASSWORD;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    change.mutate(
      { current: cur, next },
      {
        onSuccess: () => {
          setCur("");
          setNext("");
          setAgain("");
        },
      },
    );
  };

  return (
    <Card title="내 계정">
      <dl className="grid grid-cols-[84px_1fr] gap-y-1.5 text-[13.5px]">
        <dt className="text-muted">이름</dt>
        <dd className="text-fg">{me.display_name}</dd>
        <dt className="text-muted">아이디</dt>
        <dd className="font-mono text-[12.5px] text-fg-2">{me.login}</dd>
        <dt className="text-muted">권한</dt>
        <dd className="text-fg-2">{roleKo[me.role]}</dd>
        <dt className="text-muted">비밀번호</dt>
        <dd className="num text-fg-2">{dateTime(me.password_changed_at)} 변경</dd>
      </dl>
      <form onSubmit={submit} className="mt-5 space-y-2.5 border-t border-line pt-4">
        <div className="text-xs font-semibold text-muted">비밀번호 변경</div>
        <input className="ctl w-full" type="password" autoComplete="current-password" placeholder="현재 비밀번호" value={cur} onChange={(e) => setCur(e.target.value)} />
        <input className="ctl w-full" type="password" autoComplete="new-password" placeholder={`새 비밀번호 (${MIN_PASSWORD}자 이상)`} value={next} onChange={(e) => setNext(e.target.value)} />
        <input className="ctl w-full" type="password" autoComplete="new-password" placeholder="새 비밀번호 확인" value={again} onChange={(e) => setAgain(e.target.value)} />
        {(mismatch || short) && <p className="text-xs text-warning">{short ? `${MIN_PASSWORD}자 이상이어야 합니다` : "두 비밀번호가 다릅니다"}</p>}
        {change.error && <ErrorBox error={change.error} />}
        {change.isSuccess && <p className="text-xs text-success">변경했습니다. 다른 곳에 로그인된 세션은 모두 로그아웃됐습니다.</p>}
        <div className="flex justify-end">
          <button className="btn-primary" disabled={!cur || !next || next !== again || short || change.isPending}>
            {change.isPending ? "변경 중…" : "변경"}
          </button>
        </div>
      </form>
    </Card>
  );
}
