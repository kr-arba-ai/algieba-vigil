// 룰 테스트: paste a raw log line (or open a stored log from 로그 검색) and
// see which rules match, or how one rule or a draft YAML decides on it.

import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useEffect, useMemo, useState } from "react";
import { useRule, useRules, useRuleTest } from "../../api/queries";
import type { LogSourceKind, RuleTestResponse, RuleTestResult } from "../../api/types";
import { LevelText } from "../../components/Chips";
import { Page, PageHeader } from "../../components/Layout";
import { Card, Empty, ErrorBox } from "../../components/States";
import { samples, sourceKo } from "./samples";
import { Condition } from "./Trace";

type RuleMode = "all" | "one" | "draft";

export function RuleTestPage() {
  const search = useSearch({ from: "/_app/aegis/test" });
  const navigate = useNavigate({ from: "/aegis/test" });
  const rules = useRules();
  const sigmaRules = useMemo(() => (rules.data?.rules ?? []).filter((r) => r.origin.type === "sigma"), [rules.data]);

  const [source, setSource] = useState<LogSourceKind>("linux_auth_log");
  const [line, setLine] = useState(samples.linux_auth_log[0]?.line ?? "");
  const [mode, setMode] = useState<RuleMode>(search.rule ? "one" : "all");
  const [ruleId, setRuleId] = useState(search.rule ?? "");
  const [draft, setDraft] = useState("");
  const test = useRuleTest();
  const picked = useRule(ruleId, mode === "one");
  const logId = search.log;

  // Start a draft from the selected rule's YAML.
  const copyToDraft = () => {
    if (picked.data?.yaml) {
      setDraft(picked.data.yaml);
      setMode("draft");
    }
  };

  const run = () => {
    test.mutate({
      ...(logId ? { log_id: logId } : { source, line }),
      ...(mode === "one" && ruleId ? { rule_id: ruleId } : {}),
      ...(mode === "draft" ? { yaml: draft } : {}),
    });
  };

  // A stored log from 로그 검색 runs against every rule right away.
  useEffect(() => {
    if (logId) test.mutate({ log_id: logId, ...(search.rule ? { rule_id: search.rule } : {}) });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [logId]);

  return (
    <>
      <PageHeader
        title="룰 테스트"
        desc="로그 한 줄을 넣고 어떤 룰이 맞는지, 룰의 조건마다 맞았는지 봅니다. 아무것도 저장하지 않습니다."
        actions={
          <Link to="/aegis" className="btn">
            룰 목록
          </Link>
        }
      />
      <Page>
        <div className="grid gap-5 xl:grid-cols-[minmax(0,5fr)_minmax(0,6fr)]">
          <div className="space-y-5">
            <Card title="로그">
              {logId ? (
                <div className="flex items-center justify-between gap-3 text-[13px]">
                  <span>
                    저장된 로그 <span className="font-mono text-fg-2">{logId}</span>
                  </span>
                  <button type="button" className="btn h-8" onClick={() => void navigate({ search: (s) => ({ ...s, log: undefined }) })}>
                    직접 붙여넣기
                  </button>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex flex-wrap gap-1.5">
                    {(Object.keys(sourceKo) as LogSourceKind[]).map((k) => (
                      <button
                        key={k}
                        type="button"
                        onClick={() => {
                          setSource(k);
                          setLine(samples[k][0]?.line ?? "");
                        }}
                        className={`h-8 rounded-ctl border px-3 text-[13px] ${
                          source === k ? "border-accent/50 bg-accent-soft font-semibold text-accent" : "border-line-strong text-muted hover:text-fg-2"
                        }`}
                      >
                        {sourceKo[k]}
                      </button>
                    ))}
                  </div>
                  <textarea
                    className="ctl h-36 w-full resize-y py-2 font-mono text-[12.5px] leading-relaxed"
                    value={line}
                    onChange={(e) => setLine(e.target.value)}
                    spellCheck={false}
                    aria-label="로그 원본 한 줄"
                  />
                  <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
                    <span className="text-faint">예시</span>
                    {samples[source].map((s) => (
                      <button key={s.label} type="button" className="rounded-full border border-line px-2.5 py-1 text-muted hover:border-accent/50 hover:text-accent" onClick={() => setLine(s.line)}>
                        {s.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </Card>

            <Card title="룰">
              <div className="space-y-3">
                <div className="flex rounded-ctl border border-line-strong bg-surface p-0.5 text-[13px]">
                  {(
                    [
                      ["all", "모든 룰"],
                      ["one", "룰 하나"],
                      ["draft", "직접 작성 (YAML)"],
                    ] as const
                  ).map(([m, label]) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => setMode(m)}
                      className={`h-8 flex-1 rounded-[6px] px-3 ${mode === m ? "bg-accent-soft font-semibold text-accent" : "text-muted hover:text-fg-2"}`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                {mode === "all" && <p className="text-[12.5px] text-muted">Sigma 룰 {sigmaRules.length}개를 모두 돌려 맞는 것만 보여줍니다. 꺼진 룰도 포함합니다.</p>}
                {mode === "one" && (
                  <div className="flex gap-2">
                    <select className="ctl min-w-0 flex-1" value={ruleId} onChange={(e) => setRuleId(e.target.value)} aria-label="룰 선택">
                      <option value="">룰을 고르세요</option>
                      {sigmaRules.map((r) => (
                        <option key={r.id} value={r.id}>
                          {r.title}
                        </option>
                      ))}
                    </select>
                    <button type="button" className="btn" disabled={!picked.data?.yaml} onClick={copyToDraft} title="이 룰의 YAML로 초안을 만듭니다">
                      고쳐서 시험
                    </button>
                  </div>
                )}
                {mode === "draft" && (
                  <textarea
                    className="ctl h-72 w-full resize-y py-2 font-mono text-[12.5px] leading-relaxed"
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    placeholder={"title: ...\nlogsource:\n  product: linux\ndetection:\n  selection:\n    event.action: sudo-command\n  condition: selection"}
                    spellCheck={false}
                    aria-label="Sigma YAML 초안"
                  />
                )}
                <div className="flex justify-end">
                  <button
                    type="button"
                    className="btn-primary"
                    onClick={run}
                    disabled={test.isPending || (mode === "one" && !ruleId) || (mode === "draft" && !draft.trim()) || (!logId && !line.trim())}
                  >
                    {test.isPending ? "확인 중…" : "테스트"}
                  </button>
                </div>
              </div>
            </Card>
          </div>

          <div className="space-y-5">
            {test.error && <ErrorBox error={test.error} />}
            {test.data ? <Results data={test.data} all={mode === "all" && !search.rule} /> : !test.error && (
              <Card>
                <Empty title="왼쪽에서 로그와 룰을 고르고 테스트를 누르세요" />
              </Card>
            )}
          </div>
        </div>
      </Page>
    </>
  );
}

function Results({ data, all }: { data: RuleTestResponse; all: boolean }) {
  const matched = data.results.filter((r) => r.matched);
  return (
    <>
      <Card title="결과">
        <div className={`rounded-ctl px-4 py-3 text-[14px] font-semibold ${matched.length ? "bg-danger-bg text-danger" : "bg-success-bg text-success"}`}>
          {all
            ? matched.length
              ? `룰 ${data.tested}개 중 ${matched.length}개가 맞음 → 알림 ${matched.length}건`
              : `룰 ${data.tested}개 중 맞는 룰 없음`
            : matched.length
              ? "룰에 맞음 → 알림 생성"
              : "룰에 맞지 않음"}
        </div>
        <div className="mt-3 text-[12.5px] text-muted">
          이 로그의 소스: <span className="font-mono text-fg-2">{data.source.product}</span>
          {data.source.services.length > 0 && (
            <>
              {" "}
              · service <span className="font-mono text-fg-2">{data.source.services.join(", ")}</span>
            </>
          )}
          {data.source.categories.length > 0 && (
            <>
              {" "}
              · category <span className="font-mono text-fg-2">{data.source.categories.join(", ")}</span>
            </>
          )}
          {data.log.event.action && (
            <>
              {" "}
              · 동작 <span className="font-mono text-fg-2">{data.log.event.action}</span>
            </>
          )}
        </div>
      </Card>
      {data.results.map((r) => (
        <ResultCard key={r.id} r={r} />
      ))}
      <FieldsCard fields={data.fields} />
    </>
  );
}

function ResultCard({ r }: { r: RuleTestResult }) {
  return (
    <Card
      title={
        <span className="inline-flex flex-wrap items-center gap-2">
          <span className={r.matched ? "text-danger" : "text-success"}>{r.matched ? "맞음" : "맞지 않음"}</span>
          <span>{r.title}</span>
          <LevelText level={r.level} />
          {!r.enabled && <span className="text-[12px] font-normal text-faint">(꺼짐 또는 초안)</span>}
        </span>
      }
    >
      {!r.logsource_ok && (
        <p className="mb-3 rounded-ctl bg-warning-bg px-3 py-2 text-[12.5px] text-warning">
          이 룰의 logsource가 이 로그와 달라서 실제로는 돌지 않습니다. 아래는 조건만 따져 본 결과입니다.
        </p>
      )}
      {r.trace.conditions.map((c, i) => (
        <Condition key={i} c={c} />
      ))}
    </Card>
  );
}

/** Flat `path = value` view of what the rule sees, so field names can be copied into YAML. */
function FieldsCard({ fields }: { fields: Record<string, unknown> }) {
  const [open, setOpen] = useState(false);
  const rows = useMemo(() => {
    const out: [string, string][] = [];
    const walk = (v: unknown, path: string) => {
      if (v === null || v === undefined || path === "event.original" || path === "id") return;
      if (Array.isArray(v)) {
        if (v.length) out.push([path, v.map((x) => (typeof x === "object" ? JSON.stringify(x) : String(x))).join(", ")]);
      } else if (typeof v === "object") {
        for (const [k, x] of Object.entries(v)) walk(x, path ? `${path}.${k}` : k);
      } else out.push([path, String(v)]);
    };
    walk(fields, "");
    return out.sort((a, b) => a[0].localeCompare(b[0]));
  }, [fields]);
  return (
    <Card
      title={`룰이 보는 필드 (${rows.length})`}
      actions={
        <button type="button" className="btn h-7 px-2 text-xs" onClick={() => setOpen((v) => !v)}>
          {open ? "접기" : "펼치기"}
        </button>
      }
    >
      {open ? (
        <dl className="grid grid-cols-[minmax(140px,auto)_1fr] gap-x-3 gap-y-1 text-[12.5px]">
          {rows.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="font-mono text-faint">{k}</dt>
              <dd className="font-mono break-all text-fg-2">{v}</dd>
            </div>
          ))}
        </dl>
      ) : (
        <p className="text-[12.5px] text-muted">YAML에 쓸 수 있는 필드 이름과 이 로그의 값입니다. keywords는 원본 줄(event.original)까지 찾습니다.</p>
      )}
    </Card>
  );
}
