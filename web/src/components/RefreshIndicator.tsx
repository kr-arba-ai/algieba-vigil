// "마지막 갱신 HH:MM:SS". Says "연결 끊김" only after several failures in a
// row, so one slow or dropped poll does not make it flicker.

import { useIsFetching } from "@tanstack/react-query";
import { FAIL_THRESHOLD, useConnection } from "../api/connection";
import { hms } from "../lib/format";

export function RefreshIndicator() {
  const { lastOk, failures, lastErrorKind } = useConnection();
  const fetching = useIsFetching() > 0;
  const down = failures >= FAIL_THRESHOLD;

  let dot = "bg-success";
  let text = lastOk ? `마지막 갱신 ${hms(lastOk)}` : "불러오는 중";
  if (down) {
    dot = "bg-danger";
    text = lastErrorKind === "network" ? "연결 끊김" : "서버 오류";
    if (lastOk) text += ` · 마지막 갱신 ${hms(lastOk)}`;
  } else if (failures > 0) {
    dot = "bg-warning";
  }

  return (
    <div
      className="flex h-8 items-center gap-2 rounded-full border border-line bg-surface px-3 text-xs text-muted"
      title={down ? "서버에 연결할 수 없습니다. 자동으로 다시 시도합니다." : undefined}
    >
      <span className={`size-2 rounded-full ${dot} ${fetching && !down ? "animate-pulse" : ""}`} />
      <span className="num whitespace-nowrap">{text}</span>
    </div>
  );
}
