"""Sets a console account's password directly in PostgreSQL.

For when nobody can log in to change it (forgotten password, locked-out
admin). The new password is typed at a hidden prompt and never printed.
The account is logged out everywhere and the reset is written to the
auth audit log (actor `cli`).

    python deploy/reset-password.py admin

Reads VIGIL_PG_URL from the repo's .env, like dev-server.ps1.
Needs: pip install "psycopg[binary]" argon2-cffi
"""

import getpass
import pathlib
import sys

import psycopg
from argon2 import PasswordHasher

MIN_PASSWORD_LEN = 10  # same as vigil-server/src/auth.rs
ENV_FILE = pathlib.Path(__file__).resolve().parent.parent / ".env"


def pg_url() -> str:
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() == "VIGIL_PG_URL":
            return value.strip()
    sys.exit(f"VIGIL_PG_URL not found in {ENV_FILE}")


def ask_password() -> str:
    pw = getpass.getpass("새 비밀번호: ")
    if len(pw) < MIN_PASSWORD_LEN:
        sys.exit(f"비밀번호는 {MIN_PASSWORD_LEN}자 이상이어야 합니다")
    if getpass.getpass("한 번 더: ") != pw:
        sys.exit("두 번 입력한 비밀번호가 다릅니다")
    return pw


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("사용법: python deploy/reset-password.py <로그인 아이디>")
    login = sys.argv[1].strip().lower()  # normalize_login()
    with psycopg.connect(pg_url()) as db:
        row = db.execute("SELECT id FROM users WHERE login = %s", (login,)).fetchone()
        if row is None:
            sys.exit(f"'{login}' 계정이 없습니다")
        user_id = row[0]
        phc = PasswordHasher().hash(ask_password())  # argon2id PHC string
        db.execute(
            "UPDATE users SET password_hash = %s, password_changed_at = now(), updated_at = now() WHERE id = %s",
            (phc, user_id),
        )
        db.execute("DELETE FROM sessions WHERE user_id = %s", (user_id,))
        db.execute(
            "INSERT INTO auth_audit (at, login, user_id, actor, kind, ip, detail)"
            " VALUES (now(), %s, %s, 'cli', 'password_reset', '-', 'deploy/reset-password.py')",
            (login, user_id),
        )
    print(f"'{login}' 비밀번호를 바꿨습니다. 기존 세션은 모두 로그아웃됐습니다.")


if __name__ == "__main__":
    main()
