import type { EventDetail, EntityRef } from "../../api/types";
import { Entity, type EntityType } from "../../components/Entity";
import { Card } from "../../components/States";
import { dateTime, span } from "../../lib/format";
import { ActionsCard } from "./ActionsCard";
import { AiPanel } from "./AiPanel";
import { NotesCard } from "./NotesCard";
import { TriageCard } from "./TriageCard";
import { VulnsCard } from "./VulnsCard";

const riskFactors: { key: keyof EventDetail["risk"]; label: string; cap: number }[] = [
  { key: "rule_severity", label: "룰 심각도", cap: 40 },
  { key: "attack_stage", label: "공격 단계", cap: 20 },
  { key: "threat_intel", label: "위협 인텔", cap: 15 },
  { key: "asset_criticality", label: "자산 중요도", cap: 15 },
  { key: "vulnerability", label: "취약점", cap: 10 },
];

const roleLabel: Record<string, string> = { source: "출발지", destination: "목적지", host: "호스트", actor: "사용자" };

export function OverviewTab({ ev }: { ev: EventDetail }) {
  const rules = [...new Set(ev.alerts.map((a) => a.rule.title))];
  const techniques = [...new Set(ev.alerts.flatMap((a) => a.rule.techniques ?? []))];

  return (
    <div className="grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(320px,1fr)]">
      <div className="space-y-5">
        <Card title="요약">
          <dl className="grid grid-cols-[100px_1fr] gap-x-4 gap-y-2.5 text-[13.5px]">
            <dt className="text-muted">기간</dt>
            <dd>
              <span className="num">{dateTime(ev.first_seen)}</span> ~ <span className="num">{dateTime(ev.last_seen)}</span>
              <span className="ml-2 text-muted">({span(ev.first_seen, ev.last_seen)})</span>
            </dd>
            <dt className="text-muted">알림</dt>
            <dd>
              <span className="num">{ev.alert_count}</span>건 · {rules.join(", ") || "–"}
            </dd>
            <dt className="text-muted">ATT&amp;CK</dt>
            <dd className="font-mono text-[12.5px]">{techniques.join(", ") || <span className="font-sans text-faint">–</span>}</dd>
          </dl>
        </Card>

        <div className="grid gap-5 lg:grid-cols-2">
          <Card title="관련 엔터티">
            <Entities entities={ev.entities} />
          </Card>
          <Card title={<>위험도 구성 <span className="num ml-1 text-muted">{ev.risk_score}/100</span></>}>
            <ul className="space-y-2.5">
              {riskFactors.map((f) => {
                const v = Math.min(ev.risk[f.key], f.cap);
                return (
                  <li key={f.key} className="grid grid-cols-[84px_1fr_48px] items-center gap-3 text-[13px]">
                    <span className="text-muted">{f.label}</span>
                    <span className="h-1.5 overflow-hidden rounded-full bg-surface-2">
                      <span className="block h-full rounded-full bg-gold" style={{ width: `${(v / f.cap) * 100}%` }} />
                    </span>
                    <span className="num text-right text-fg-2">
                      {v}
                      <span className="text-faint">/{f.cap}</span>
                    </span>
                  </li>
                );
              })}
            </ul>
          </Card>
        </div>

        <VulnsCard ev={ev} />

        <AiPanel ev={ev} />
      </div>

      <div className="space-y-5">
        <ActionsCard ev={ev} />
        <TriageCard key={ev.updated_at} ev={ev} />
        <NotesCard ev={ev} />
      </div>
    </div>
  );
}

function Entities({ entities }: { entities: EntityRef[] }) {
  if (entities.length === 0) return <span className="text-faint">없음</span>;
  const byRole = new Map<string, EntityRef[]>();
  for (const e of entities) byRole.set(e.role, [...(byRole.get(e.role) ?? []), e]);
  return (
    <dl className="grid grid-cols-[64px_1fr] gap-x-3 gap-y-2 text-[13.5px]">
      {[...byRole].map(([role, list]) => (
        <div key={role} className="contents">
          <dt className="text-muted">{roleLabel[role] ?? role}</dt>
          <dd className="flex flex-wrap gap-x-2 gap-y-1">
            {list.map((e) => (
              <Entity key={`${e.entity.kind}:${e.entity.value}`} type={e.entity.kind as EntityType} value={e.entity.value} />
            ))}
          </dd>
        </div>
      ))}
    </dl>
  );
}
