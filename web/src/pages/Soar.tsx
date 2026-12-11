// SOAR 승인·실행: response actions that playbooks proposed, waiting for an
// analyst; blocks in force; the history of everything sent to agents; and
// the playbooks themselves.

import { Link } from "@tanstack/react-router";
import { useActions, useAgents, usePlaybooks, useReloadPlaybooks } from "../api/queries";
import type { ActionView, Playbook } from "../api/types";
import { LevelText } from "../components/Chips";
import { Page, PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Loading } from "../components/States";
import { dateTime, evtId, fmtNum } from "../lib/format";
import { hasRole, useUser } from "../lib/session";
import { useNow } from "../lib/useNow";
import { ActionItem, StatusPill } from "./soar/ActionItem";
import { durationKo } from "./soar/labels";

const DAY_MS = 24 * 3600 * 1000;

export function SoarPage() {
  const { data, error, isPending } = useActions();
  const admin = hasRole(useUser(), "admin");
  const reload = useReloadPlaybooks();
  const now = useNow();

  const all = data?.actions ?? [];
  const pending = all.filter((a) => a.status === "proposed");
  const inForce = all.filter((a) => a.in_force);
  const recent = (a: ActionView) => a.finished_at && now - new Date(a.finished_at).getTime() < DAY_MS;
  const done24 = all.filter((a) => a.status === "succeeded" && recent(a)).length;
  const bad24 = all.filter((a) => (a.status === "failed" || a.status === "rejected" || a.status === "expired") && recent(a)).length;

  return (
    <>
      <PageHeader
        title="SOAR 승인·실행"
        desc="지금 승인을 기다리는 대응 조치는 무엇인가? 플레이북이 제안하고, 분석가가 승인하면, 그 호스트의 에이전트가 실행합니다"
        actions={
          admin && (
            <button type="button" className="btn" onClick={() => reload.mutate()} disabled={reload.isPending}>
              {reload.isPending ? "읽는 중…" : "플레이북 다시 읽기"}
            </button>
          )
        }
      />
      <Page>
        {reload.data && (
          <div className="rounded-ctl border border-success/30 bg-success-bg px-4 py-2.5 text-[13px] text-success">
            플레이북 {reload.data.playbooks.length}개를 다시 읽었습니다{reload.data.errors.length ? ` · 오류 ${reload.data.errors.length}건` : ""}.
          </div>
        )}
        {reload.error && <ErrorBox error={reload.error} />}

        <div className="grid gap-3 sm:grid-cols-4">
          <Stat label="승인 대기" value={pending.length} warn={pending.length > 0} />
          <Stat label="차단 중" value={inForce.length} />
          <Stat label="24시간 실행 완료" value={done24} />
          <Stat label="24시간 실패·거부·만료" value={bad24} warn={bad24 > 0} />
        </div>

        {isPending ? (
          <Loading />
        ) : error && !data ? (
          <ErrorBox error={error} />
        ) : (
          <>
            <Card title={<>승인 대기 <span className="num ml-1 text-muted">{pending.length}</span></>}>
              {pending.length === 0 ? (
                <Empty title="승인을 기다리는 조치가 없습니다">플레이북이 알림에 맞춰 조치를 제안하면 여기에 나타납니다.</Empty>
              ) : (
                <ul className="space-y-5">
                  {pending.map((a) => (
                    <li key={a.id}>
                      <ActionItem a={a} />
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            {inForce.length > 0 && (
              <Card title={<>차단 중 <span className="num ml-1 text-muted">{inForce.length}</span></>}>
                <ul className="space-y-5">
                  {inForce.map((a) => (
                    <li key={a.id}>
                      <ActionItem a={a} />
                    </li>
                  ))}
                </ul>
              </Card>
            )}

            <History actions={all.filter((a) => a.status !== "proposed" && !a.in_force)} />
          </>
        )}

        <div className="grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(300px,1fr)]">
          <Playbooks />
          <AgentsCard />
        </div>
      </Page>
    </>
  );
}

function History({ actions }: { actions: ActionView[] }) {
  return (
    <Card title="기록" bodyClass="">
      {actions.length === 0 ? (
        <Empty title="아직 실행한 조치가 없습니다" />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-[13px]">
            <thead>
              <tr>
                <th className="th">상태</th>
                <th className="th">조치</th>
                <th className="th">호스트</th>
                <th className="th">이벤트</th>
                <th className="th">결정</th>
                <th className="th">결과</th>
                <th className="th">제안 시각</th>
              </tr>
            </thead>
            <tbody>
              {actions.map((a) => (
                <tr key={a.id}>
                  <td className="td">
                    <StatusPill a={a} />
                  </td>
                  <td className="td">
                    <span className="font-medium">{a.label}</span>
                    {a.playbook_title && <div className="text-[11.5px] text-faint">{a.playbook_title}</div>}
                  </td>
                  <td className="td">{a.hostname}</td>
                  <td className="td">
                    {a.event_id ? (
                      <Link to="/events/$eventId" params={{ eventId: evtId(a.event_id) }} className="font-mono text-accent hover:underline">
                        {evtId(a.event_id)}
                      </Link>
                    ) : (
                      <span className="text-faint">—</span>
                    )}
                  </td>
                  <td className="td text-muted">{a.decided_by ?? <span className="text-faint">—</span>}</td>
                  <td className="td max-w-[420px] text-[12.5px] text-fg-2">{a.detail ?? <span className="text-faint">—</span>}</td>
                  <td className="td num whitespace-nowrap text-muted">{dateTime(a.proposed_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function Playbooks() {
  const { data, error } = usePlaybooks();
  return (
    <Card title="플레이북" actions={data && <span className="font-mono text-[11.5px] text-faint">{data.dir}</span>}>
      {error && !data ? (
        <ErrorBox error={error} />
      ) : !data ? (
        <Loading />
      ) : (
        <div className="space-y-4">
          {data.playbooks.length === 0 && <Empty title="플레이북이 없습니다" />}
          <ul className="space-y-3">
            {data.playbooks.map((p) => (
              <PlaybookRow key={p.id} p={p} />
            ))}
          </ul>
          {data.errors.length > 0 && (
            <ul className="space-y-1 text-[12.5px]">
              {data.errors.map((e, i) => (
                <li key={i}>
                  <span className="font-mono text-fg-2">{e.file}</span> <span className="text-danger">{e.message}</span>
                </li>
              ))}
            </ul>
          )}
          <div className="border-t border-line pt-3 text-[12.5px] text-muted">
            차단하지 않는 주소: 루프백·멀티캐스트 등 특수 주소
            {data.protected.length > 0 && (
              <>
                , <span className="font-mono text-fg-2">{data.protected.join(", ")}</span>
              </>
            )}{" "}
            (서버 <code>VIGIL_SOAR_PROTECT</code>, 에이전트 <code>never_block</code>와 서버 주소도 따로 막음)
          </div>
        </div>
      )}
    </Card>
  );
}

function PlaybookRow({ p }: { p: Playbook }) {
  return (
    <li className={`rounded-ctl border border-line px-4 py-3 ${p.enabled ? "" : "opacity-60"}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-semibold text-fg">{p.title}</span>
        <span className={`rounded-full px-2 text-[11px] leading-5 font-semibold ${p.enabled ? "bg-success-bg text-success" : "bg-surface-2 text-muted"}`}>
          {p.enabled ? "켜짐" : "꺼짐"}
        </span>
        <span className="ml-auto font-mono text-[11.5px] text-faint">{p.file}</span>
      </div>
      {p.description && <p className="mt-1 text-[12.5px] text-muted">{p.description}</p>}
      <div className="mt-2 grid grid-cols-[52px_1fr] gap-x-3 gap-y-1 text-[12.5px]">
        <span className="text-muted">조건</span>
        <span>
          {p.rules.map((r) => (
            <code key={r} className="mr-1.5 text-fg-2">
              {r}
            </code>
          ))}
          {p.min_level && (
            <span className="text-muted">
              · 수준 <LevelText level={p.min_level} /> 이상
            </span>
          )}
        </span>
        <span className="text-muted">조치</span>
        <span>
          알림의 출발지 IP를 해당 호스트에서 <b>{durationKo(p.action.duration_secs)}</b> 차단 (승인 필요)
        </span>
      </div>
    </li>
  );
}

function AgentsCard() {
  const { data } = useAgents();
  const agents = data ?? [];
  return (
    <Card title="에이전트 대응 기능">
      {agents.length === 0 ? (
        <Empty title="에이전트가 없습니다" />
      ) : (
        <ul className="space-y-2 text-[13px]">
          {agents.map((a) => {
            const on = a.agent?.response ?? false;
            return (
              <li key={a.agent_id} className="flex items-center justify-between gap-3">
                <span>
                  {a.hostname} <span className="text-[11.5px] text-faint">{a.agent?.os ?? ""}</span>
                </span>
                <span className={on ? "font-semibold text-success" : "text-faint"}>{on ? "켜짐" : "꺼짐"}</span>
              </li>
            );
          })}
        </ul>
      )}
      <p className="mt-3 text-[12px] text-muted">
        켜진 에이전트만 승인된 조치를 실행합니다. Linux는 nftables로 차단하고, 시간이 지나면 커널이 스스로 풉니다.
      </p>
    </Card>
  );
}

function Stat({ label, value, warn }: { label: string; value: number; warn?: boolean }) {
  return (
    <div className="card px-4 py-3">
      <div className="text-xs text-muted">{label}</div>
      <div className={`num mt-1 text-[22px] font-bold ${warn ? "text-warning" : "text-fg"}`}>{fmtNum(value)}</div>
    </div>
  );
}
