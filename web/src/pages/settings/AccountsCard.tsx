// Admin: list, add, change role, deactivate, reset password.

import { type FormEvent, useState } from "react";
import { useCreateUser, usePatchUser, useUsers } from "../../api/queries";
import type { Role, User } from "../../api/types";
import { Card, ErrorBox, Loading } from "../../components/States";
import { ago } from "../../lib/format";
import { roleKo, useUser } from "../../lib/session";
import { useNow } from "../../lib/useNow";
import { MIN_PASSWORD } from "./MyAccountCard";

const roles: Role[] = ["admin", "analyst", "viewer"];
const roleHint: Record<Role, string> = {
  admin: "모든 기능 + 계정 관리",
  analyst: "이벤트 처리, 메모, AI 분석",
  viewer: "보기만",
};

export function AccountsCard() {
  const users = useUsers();
  const patch = usePatchUser();
  const [adding, setAdding] = useState(false);

  return (
    <Card
      title="계정 관리"
      bodyClass=""
      actions={
        !adding && (
          <button type="button" className="btn" onClick={() => setAdding(true)}>
            계정 추가
          </button>
        )
      }
    >
      {adding && <AddUser onDone={() => setAdding(false)} />}
      {patch.error && (
        <div className="px-5 pt-4">
          <ErrorBox error={patch.error} />
        </div>
      )}
      {users.isPending ? (
        <Loading />
      ) : users.error ? (
        <div className="p-4">
          <ErrorBox error={users.error} />
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-[13px]">
            <thead>
              <tr>
                <th className="th">계정</th>
                <th className="th">권한</th>
                <th className="th">상태</th>
                <th className="th">마지막 로그인</th>
                <th className="th" />
              </tr>
            </thead>
            <tbody>
              {(users.data ?? []).map((u) => (
                <UserRow key={u.id} u={u} onPatch={(p) => patch.mutate({ id: u.id, patch: p })} busy={patch.isPending} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="px-5 py-3 text-xs text-faint">
        {roles.map((r) => `${roleKo[r]}: ${roleHint[r]}`).join(" · ")}. 비활성화하거나 비밀번호를 초기화하면 그 계정의 세션은 바로 끊깁니다.
      </p>
    </Card>
  );
}

function UserRow({ u, onPatch, busy }: { u: User; onPatch: (p: { role?: Role; active?: boolean; password?: string }) => void; busy: boolean }) {
  const me = useUser();
  const now = useNow(60_000);
  const self = u.id === me.id;
  const [resetting, setResetting] = useState(false);
  const [pw, setPw] = useState("");

  return (
    <>
      <tr className={u.active ? "" : "opacity-60"}>
        <td className="td">
          <div className="font-medium text-fg">
            {u.display_name}
            {self && <span className="ml-1.5 text-xs font-normal text-accent">나</span>}
          </div>
          <div className="font-mono text-[11.5px] text-faint">{u.login}</div>
        </td>
        <td className="td">
          <select
            className="ctl h-8"
            value={u.role}
            disabled={self || busy}
            title={self ? "자기 권한은 바꿀 수 없습니다" : undefined}
            onChange={(e) => onPatch({ role: e.target.value as Role })}
          >
            {roles.map((r) => (
              <option key={r} value={r}>
                {roleKo[r]}
              </option>
            ))}
          </select>
        </td>
        <td className="td">
          <span className={`text-xs font-medium ${u.active ? "text-success" : "text-faint"}`}>{u.active ? "활성" : "비활성"}</span>
        </td>
        <td className="td text-muted">{u.last_login_at ? ago(u.last_login_at, now) : "없음"}</td>
        <td className="td text-right whitespace-nowrap">
          <button type="button" className="text-xs text-muted hover:text-accent" onClick={() => setResetting((v) => !v)}>
            비밀번호 초기화
          </button>
          {!self && (
            <button
              type="button"
              className={`ml-3 text-xs ${u.active ? "text-danger hover:underline" : "text-accent hover:underline"}`}
              disabled={busy}
              onClick={() => onPatch({ active: !u.active })}
            >
              {u.active ? "비활성화" : "활성화"}
            </button>
          )}
        </td>
      </tr>
      {resetting && (
        <tr>
          <td colSpan={5} className="border-b border-line bg-surface-2 px-3 py-2.5">
            <form
              className="flex items-center gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                onPatch({ password: pw });
                setPw("");
                setResetting(false);
              }}
            >
              <span className="text-xs text-muted">{u.login}의 새 비밀번호</span>
              <input className="ctl h-8 w-56" type="password" autoComplete="new-password" placeholder={`${MIN_PASSWORD}자 이상`} value={pw} onChange={(e) => setPw(e.target.value)} />
              <button className="btn h-8" disabled={pw.length < MIN_PASSWORD || busy}>
                설정
              </button>
              <button type="button" className="text-xs text-muted hover:text-fg-2" onClick={() => setResetting(false)}>
                취소
              </button>
            </form>
          </td>
        </tr>
      )}
    </>
  );
}

function AddUser({ onDone }: { onDone: () => void }) {
  const create = useCreateUser();
  const [login, setLogin] = useState("");
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("analyst");
  const [pw, setPw] = useState("");
  const valid = /^[a-z0-9._-]{2,32}$/.test(login.trim().toLowerCase()) && pw.length >= MIN_PASSWORD;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate({ login: login.trim(), display_name: name.trim() || undefined, role, password: pw }, { onSuccess: onDone });
  };

  return (
    <form onSubmit={submit} className="space-y-3 border-b border-line bg-surface-2 px-5 py-4">
      <div className="grid gap-2.5 sm:grid-cols-2">
        <input className="ctl" placeholder="아이디 (영문 소문자·숫자·._-)" autoComplete="off" value={login} onChange={(e) => setLogin(e.target.value)} />
        <input className="ctl" placeholder="표시 이름 (선택)" value={name} onChange={(e) => setName(e.target.value)} />
        <select className="ctl" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          {roles.map((r) => (
            <option key={r} value={r}>
              {roleKo[r]} · {roleHint[r]}
            </option>
          ))}
        </select>
        <input className="ctl" type="password" autoComplete="new-password" placeholder={`초기 비밀번호 (${MIN_PASSWORD}자 이상)`} value={pw} onChange={(e) => setPw(e.target.value)} />
      </div>
      {create.error && <ErrorBox error={create.error} />}
      <div className="flex justify-end gap-2">
        <button type="button" className="btn" onClick={onDone}>
          취소
        </button>
        <button className="btn-primary" disabled={!valid || create.isPending}>
          {create.isPending ? "만드는 중…" : "만들기"}
        </button>
      </div>
    </form>
  );
}
