// Menu items whose module is not built yet: a clean "준비 중" screen that says
// what the screen will do.

import { Page, PageHeader } from "../components/Layout";
import { StarMark } from "../components/Logo";

export interface PlaceholderInfo {
  path: string;
  title: string;
  question: string;
  points: string[];
  optional?: boolean;
}

export const placeholders: PlaceholderInfo[] = [
  {
    path: "/soar",
    title: "SOAR 승인·실행",
    optional: true,
    question: "지금 승인을 기다리는 대응 조치는 무엇인가?",
    points: ["플레이북이 제안한 차단·격리 단계를 승인하거나 거절", "실행 결과와 되돌리기 기록", "에이전트로 보낸 명령의 상태"],
  },
  {
    path: "/hunting",
    title: "Scout 헌팅 리포트",
    optional: true,
    question: "탐지 룰이 놓친 수상한 흐름이 있는가?",
    points: ["AI가 정해진 가설로 로그를 훑어 만든 리포트", "근거 로그와 함께 이벤트로 올리기", "가설별 실행 이력"],
  },
  {
    path: "/vulns",
    title: "취약점 (CVE)",
    optional: true,
    question: "공격받는 호스트에 실제로 악용되는 취약점이 있는가?",
    points: ["호스트별 CVE와 CVSS·EPSS", "CISA KEV 포함 여부로 위험도 가산", "이벤트와 연결된 취약 호스트 우선 표시"],
  },
  {
    path: "/reports",
    title: "기간 보고서",
    question: "이번 주(달)에 무엇이 있었고 어떻게 처리했는가?",
    points: ["기간별 이벤트 수, 판정(정탐·오탐) 비율, 처리 시간", "룰별 오탐률", "PDF로 내보내기"],
  },
  {
    path: "/ai-schedule",
    title: "AI 감시 스케줄링",
    optional: true,
    question: "어떤 대상을 언제 AI가 집중 감시하는가?",
    points: ["호스트·계정·시간대별 감시 작업 예약", "작업마다 사용 토큰과 결과", "발견 시 알림으로 올리기"],
  },
  {
    path: "/aegis",
    title: "Aegis 룰·플레이북",
    optional: true,
    question: "어떤 룰이 켜져 있고, 맞으면 무엇을 하는가?",
    points: ["Sigma 룰 목록·버전·오탐률", "룰별 플레이북 연결", "변경 이력과 되돌리기"],
  },
];

export function PlaceholderPage({ info }: { info: PlaceholderInfo }) {
  return (
    <>
      <PageHeader title={info.title} desc={info.question} />
      <Page>
        <div className="card mx-auto max-w-xl px-8 py-12 text-center">
          <div className="mx-auto mb-4 grid size-14 place-items-center rounded-full bg-accent-soft">
            <StarMark size={26} />
          </div>
          <div className="flex items-center justify-center gap-2">
            <h2 className="text-lg font-bold">준비 중</h2>
            {info.optional && (
              <span className="rounded-full border border-line-strong px-2 text-[11px] text-faint">선택 모듈</span>
            )}
          </div>
          <p className="mt-2 text-[13.5px] text-muted">이 화면은 다음 질문에 답하게 됩니다: {info.question}</p>
          <ul className="mx-auto mt-5 max-w-sm space-y-2 text-left text-[13.5px] text-fg-2">
            {info.points.map((p) => (
              <li key={p} className="flex gap-2">
                <span className="mt-2 size-1.5 shrink-0 rounded-full bg-gold" />
                {p}
              </li>
            ))}
          </ul>
        </div>
      </Page>
    </>
  );
}
