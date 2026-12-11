import { useSearch } from "@tanstack/react-router";
import { type FormEvent, useState } from "react";
import { ApiError } from "../api/client";
import { useLogin } from "../api/queries";
import { Logo } from "../components/Logo";
import { setTheme, useTheme } from "../lib/theme";

export function LoginPage() {
  const { redirect } = useSearch({ from: "/login" });
  const login = useLogin();
  const theme = useTheme();
  const [id, setId] = useState("");
  const [pw, setPw] = useState("");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    login.mutate(
      { login: id, password: pw },
      {
        // Full load: start the app fresh for this account.
        onSuccess: () => window.location.replace(redirect ?? "/"),
        onError: () => setPw(""),
      },
    );
  };

  const err = login.error;
  const message =
    err instanceof ApiError
      ? err.kind === "network"
        ? "서버에 연결할 수 없습니다."
        : err.message
      : err
        ? String(err)
        : null;

  return (
    <div className="flex min-h-full flex-col items-center justify-center bg-bg px-4">
      <form onSubmit={submit} className="card w-full max-w-sm p-8">
        <div className="mb-7 flex justify-center">
          <Logo />
        </div>
        <label className="block">
          <span className="mb-1.5 block text-xs font-medium text-muted">아이디</span>
          <input
            className="ctl h-10 w-full"
            autoComplete="username"
            autoFocus
            value={id}
            onChange={(e) => setId(e.target.value)}
          />
        </label>
        <label className="mt-4 block">
          <span className="mb-1.5 block text-xs font-medium text-muted">비밀번호</span>
          <input
            className="ctl h-10 w-full"
            type="password"
            autoComplete="current-password"
            value={pw}
            onChange={(e) => setPw(e.target.value)}
          />
        </label>
        {message && (
          <p role="alert" className="mt-4 rounded-ctl bg-danger-soft px-3 py-2 text-[13px] text-danger">
            {message}
          </p>
        )}
        <button type="submit" className="btn-primary mt-6 h-10 w-full justify-center" disabled={!id.trim() || !pw || login.isPending}>
          {login.isPending ? "확인 중…" : "로그인"}
        </button>
        <p className="mt-5 text-center text-xs text-faint">계정은 관리자가 만들어 줍니다.</p>
      </form>
      <button
        type="button"
        onClick={() => setTheme(theme === "dark" ? "light" : "dark")}
        className="mt-6 text-xs text-muted hover:text-fg-2"
      >
        {theme === "dark" ? "라이트 모드" : "다크 모드"}
      </button>
    </div>
  );
}
