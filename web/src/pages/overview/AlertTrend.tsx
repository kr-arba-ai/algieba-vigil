import { useMemo } from "react";
import type { HourCount } from "../../api/types";
import Echart from "../../components/Echart";
import { cssVar, useTheme } from "../../lib/theme";

export default function AlertTrend({ data }: { data: HourCount[] }) {
  const theme = useTheme();
  const option = useMemo(() => {
    // Colors come from the theme variables, so re-read them when it changes.
    void theme;
    const muted = cssVar("--faint");
    const line = cssVar("--border");
    return {
      animationDuration: 300,
      grid: { left: 36, right: 12, top: 12, bottom: 28 },
      tooltip: {
        trigger: "axis",
        backgroundColor: cssVar("--surface"),
        borderColor: cssVar("--border-strong"),
        textStyle: { color: cssVar("--text"), fontSize: 12 },
        formatter: (p: { name: string; value: number }[]) => `${p[0]?.name ?? ""}시<br/>알림 <b>${p[0]?.value ?? 0}</b>건`,
      },
      xAxis: {
        type: "category",
        data: data.map((h) => String(new Date(h.hour).getHours()).padStart(2, "0")),
        axisLine: { lineStyle: { color: line } },
        axisTick: { show: false },
        axisLabel: { color: muted, fontSize: 11, interval: 2 },
      },
      yAxis: {
        type: "value",
        minInterval: 1,
        splitLine: { lineStyle: { color: line } },
        axisLabel: { color: muted, fontSize: 11 },
      },
      series: [
        {
          type: "bar",
          data: data.map((h) => h.count),
          barMaxWidth: 18,
          itemStyle: { color: cssVar("--gold"), borderRadius: [3, 3, 0, 0] },
        },
      ],
    };
  }, [data, theme]);
  return <Echart option={option} height={200} />;
}
