import { useEventLogs } from "../../api/queries";
import { LogTable } from "../../components/LogTable";
import { Card, ErrorBox, Loading } from "../../components/States";

export function LogsTab({ id }: { id: number }) {
  const { data, error, isPending } = useEventLogs(id, true);
  return (
    <Card
      bodyClass=""
      title="근거 로그"
      actions={data && <span className="text-xs text-muted">알림을 일으킨 로그 {data.length}건 · 행을 누르면 원본</span>}
    >
      {isPending ? <Loading /> : error && !data ? <div className="p-4"><ErrorBox error={error} /></div> : <LogTable logs={data ?? []} emptyText="근거 로그가 없습니다 (보관 기간이 지났을 수 있습니다)." />}
    </Card>
  );
}
