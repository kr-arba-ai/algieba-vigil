// One rule: what it looks for, the YAML as written, and its latest alerts.

import { Link, useParams } from "@tanstack/react-router";
import { useState } from "react";
import { useRule } from "../../api/queries";
import { LevelText } from "../../components/Chips";
import { Entity } from "../../components/Entity";
import { Page, PageHeader } from "../../components/Layout";
import { Card, Empty, ErrorBox, Loading } from "../../components/States";
import { ago, dateTime } from "../../lib/format";
import { useNow } from "../../lib/useNow";
import { attackUrl, fpRate, kindKo, originKo } from "./labels";
import { RuleSwitch } from "./Switch";

export function RuleDetailPage() {
  const { ruleId } = useParams({ from: "/_app/aegis/rules/$ruleId" });
  const { data: r, error, isPending } = useRule(ruleId);
  const now = useNow();

  if (isPending) return <Loading />;
  if (!r) {
    return (
      <Page>
        <ErrorBox error={error} />
      </Page>
    );
  }
  const fp = fpRate(r);

  return (
    <>
      <PageHeader
        title={r.title}
        desc={
          <>
            <Link to="/aegis" className="hover:text-accent">
              Aegis 룰
            </Link>{" "}
            / <span className="font-mono">{r.id}</span>
          </>
        }
        actions={
          <>
            {r.yaml && (
              <Link to="/aegis/test" search={{ rule: r.id }} className="btn">
                이 룰로 테스트
              </Link>
            )}
            <span className="inline-flex items-center gap-2 text-[13px] text-muted">
              {r.enabled ? "켜짐" : "꺼짐"}
              <RuleSwitch rule={r} />
            </span>
          </>
        }
      />
      <Page>
        <div className="grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
          <Card title="룰 정보">
            <dl className="grid grid-cols-[96px_1fr] gap-x-4 gap-y-2.5 text-[13px]">
              <dt className="text-muted">수준</dt>
              <dd>
                <LevelText level={r.level} />
              </dd>
              <dt className="text-muted">종류</dt>
              <dd>
                {kindKo[r.kind]} · {originKo(r)}
              </dd>
              <dt className="text-muted">로그 소스</dt>
              <dd className="font-mono text-[12.5px]">{r.logsource || "모든 로그"}</dd>
              {r.origin.type === "sigma" && (
                <>
                  <dt className="text-muted">파일</dt>
                  <dd className="font-mono text-[12.5px] break-all">{r.origin.file}</dd>
                </>
              )}
              <dt className="text-muted">ATT&amp;CK</dt>
              <dd className="flex flex-wrap gap-1.5">
                {r.techniques.length === 0 && <span className="text-faint">—</span>}
                {r.techniques.map((t) => (
                  <a key={t} href={attackUrl(t)} target="_blank" rel="noreferrer" className="rounded-md bg-surface-2 px-1.5 font-mono text-[12px] text-fg-2 hover:text-accent">
                    {t}
                  </a>
                ))}
                {r.tactics.map((t) => (
                  <span key={t} className="text-[12px] text-muted">
                    {t.replaceAll("_", " ")}
                  </span>
                ))}
              </dd>
              {r.description && (
                <>
                  <dt className="text-muted">설명</dt>
                  <dd className="leading-relaxed text-fg-2">{r.description}</dd>
                </>
              )}
              {r.falsepositives && r.falsepositives.length > 0 && (
                <>
                  <dt className="text-muted">오탐 가능성</dt>
                  <dd className="text-fg-2">{r.falsepositives.join(", ")}</dd>
                </>
              )}
              <dt className="text-muted">7일 알림</dt>
              <dd>
                <span className="num">{r.stats.alerts_recent}</span>건
                {r.stats.last_alert && <span className="ml-2 text-muted">마지막 {ago(r.stats.last_alert, now)}</span>}
              </dd>
              <dt className="text-muted">오탐률</dt>
              <dd>
                {fp ? (
                  <>
                    <span className="num">{fp.pct}%</span>{" "}
                    <span className="text-muted">
                      (종료 {r.stats.closed_events}건 중 오탐 {r.stats.false_positives}건, {r.stats.verdict_days}일)
                    </span>
                  </>
                ) : (
                  <span className="text-faint">아직 종료된 이벤트가 없습니다</span>
                )}
              </dd>
              {r.references && r.references.length > 0 && (
                <>
                  <dt className="text-muted">참고</dt>
                  <dd className="space-y-0.5">
                    {r.references.map((u) => (
                      <a key={u} href={u} target="_blank" rel="noreferrer" className="block truncate text-[12.5px] text-info hover:underline">
                        {u}
                      </a>
                    ))}
                  </dd>
                </>
              )}
            </dl>
          </Card>

          {r.yaml ? <YamlCard yaml={r.yaml} /> : (
            <Card title="동작">
              <p className="text-[13px] leading-relaxed text-fg-2">
                서버에 들어 있는 룰이라 파일이 없습니다. 끄면 이 룰의 알림이 더 이상 생기지 않습니다.
              </p>
            </Card>
          )}
        </div>

        <Card title={`최근 알림 ${r.alerts.length ? `(${r.alerts.length})` : ""}`} bodyClass="">
          {r.alerts.length === 0 ? (
            <Empty title="아직 이 룰의 알림이 없습니다" />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-[13px]">
                <thead>
                  <tr>
                    <th className="th">감지</th>
                    <th className="th">이벤트</th>
                    <th className="th">알림</th>
                    <th className="th">묶음 키</th>
                    <th className="th text-right">로그</th>
                  </tr>
                </thead>
                <tbody>
                  {r.alerts.map((a) => (
                    <tr key={a.id} className="hover:bg-surface-2">
                      <td className="td whitespace-nowrap text-muted" title={dateTime(a.detected_at)}>
                        {ago(a.detected_at, now)}
                      </td>
                      <td className="td">
                        <Entity type="event" value={a.event_id} />
                      </td>
                      <td className="td">
                        {a.rule.title} <LevelText level={a.rule.level} />
                      </td>
                      <td className="td font-mono text-[12px] text-fg-2">{a.group_key}</td>
                      <td className="td num text-right">{a.log_ids.length}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </Page>
    </>
  );
}

function YamlCard({ yaml }: { yaml: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Card
      title="Sigma YAML"
      actions={
        <button
          type="button"
          className="btn h-7 px-2 text-xs"
          onClick={() => {
            void navigator.clipboard.writeText(yaml).then(() => {
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            });
          }}
        >
          {copied ? "복사됨" : "복사"}
        </button>
      }
      bodyClass="p-0"
    >
      <pre className="max-h-[560px] overflow-auto p-4 font-mono text-[12.5px] leading-relaxed text-fg-2">{yaml}</pre>
    </Card>
  );
}
