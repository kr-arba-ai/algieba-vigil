// Event detail: 개요 / 알림 / 로그 / 이력 tabs. The tab is in the URL
// (?tab=logs) so entity menus can link straight to the evidence.

import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { useEvent } from "../api/queries";
import { RiskChip, StatusBadge } from "../components/Chips";
import { Page, PageHeader } from "../components/Layout";
import { Empty, ErrorBox, Loading } from "../components/States";
import { Tabs } from "../components/Tabs";
import { evtId, parseEvtId } from "../lib/format";
import { AlertsTab } from "./event/AlertsTab";
import { HistoryTab } from "./event/HistoryTab";
import { LogsTab } from "./event/LogsTab";
import { OverviewTab } from "./event/OverviewTab";

export const eventTabs = ["overview", "alerts", "logs", "history"] as const;
export type EventTab = (typeof eventTabs)[number];

export function EventDetailPage() {
  const { eventId } = useParams({ from: "/_app/events/$eventId" });
  const id = parseEvtId(eventId);
  if (id === null) {
    return (
      <>
        <PageHeader title="이벤트" />
        <Page>
          <Empty title={`"${eventId}"는 이벤트 번호가 아닙니다`}>EVT-0001 또는 1 형식으로 입력하세요.</Empty>
        </Page>
      </>
    );
  }
  return <EventDetailView id={id} />;
}

function EventDetailView({ id }: { id: number }) {
  const { tab = "overview" } = useSearch({ from: "/_app/events/$eventId" });
  const navigate = useNavigate({ from: "/events/$eventId" });
  const { data: ev, error, isPending } = useEvent(id);

  const back = (
    <Link to="/events" className="text-muted hover:text-accent">
      이벤트 관리
    </Link>
  );

  if (isPending || (error && !ev)) {
    return (
      <>
        <PageHeader title={evtId(id)} desc={back} />
        <Page>{isPending ? <Loading /> : <ErrorBox error={error} />}</Page>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title={
          <span className="flex items-center gap-3">
            <span className="font-mono text-[15px] font-medium text-muted">{evtId(ev.id)}</span>
            <span className="truncate">{ev.title}</span>
          </span>
        }
        desc={back}
        actions={
          <span className="flex items-center gap-2">
            <RiskChip score={ev.risk_score} />
            <StatusBadge status={ev.status} resolution={ev.resolution} />
          </span>
        }
      />
      <Page>
        <Tabs
          value={tab}
          onChange={(t) => void navigate({ search: { tab: t === "overview" ? undefined : t }, replace: true })}
          items={[
            { id: "overview", label: "개요" },
            { id: "alerts", label: <>알림 <span className="num text-faint">{ev.alerts.length}</span></> },
            { id: "logs", label: "로그" },
            { id: "history", label: <>이력 <span className="num text-faint">{ev.activities.length}</span></> },
          ]}
        />
        {tab === "overview" && <OverviewTab ev={ev} />}
        {tab === "alerts" && <AlertsTab ev={ev} />}
        {tab === "logs" && <LogsTab id={ev.id} />}
        {tab === "history" && <HistoryTab ev={ev} />}
      </Page>
    </>
  );
}
