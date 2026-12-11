// 모듈 설정. For now only the analyst name (no login yet); module toggles
// come with the module registry.

import { useState } from "react";
import { useStats } from "../api/queries";
import { Page, PageHeader } from "../components/Layout";
import { Card } from "../components/States";
import { setAnalyst, useAnalyst } from "../lib/analyst";

export function SettingsPage() {
  const me = useAnalyst();
  const [name, setName] = useState(me);
  const [saved, setSaved] = useState(false);
  const { data } = useStats();

  return (
    <>
      <PageHeader title="모듈 설정" desc="이 화면의 사용자와 모듈 구성" />
      <Page>
        <div className="grid max-w-4xl gap-5 lg:grid-cols-2">
          <Card title="분석가 이름">
            <p className="mb-3 text-[13px] text-muted">
              아직 로그인이 없어 이 브라우저에 저장합니다. 처리 이력의 작업자, 담당자 &quot;나에게&quot;, 개요의 &quot;내 담당&quot;에 쓰입니다.
            </p>
            <form
              className="flex gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                setAnalyst(name);
                setSaved(true);
              }}
            >
              <input className="ctl flex-1" value={name} onChange={(e) => { setName(e.target.value); setSaved(false); }} />
              <button className="btn-primary" disabled={!name.trim() || name.trim() === me}>
                저장
              </button>
            </form>
            {saved && <p className="mt-2 text-xs text-success">저장했습니다.</p>}
          </Card>
          <Card title="모듈">
            <ul className="space-y-2 text-[13.5px]">
              {[
                ["수집·파싱 (Linux, Windows, Suricata)", true],
                ["탐지·이벤트 묶기", true],
                ["Prompt (가명 처리) + AI 분석", true],
                ["SOAR", false],
                ["Scout 헌팅", false],
                ["취약점 (CVE)", false],
              ].map(([label, on]) => (
                <li key={String(label)} className="flex items-center justify-between">
                  <span className="text-fg-2">{label}</span>
                  <span className={`text-xs font-medium ${on ? "text-success" : "text-faint"}`}>{on ? "사용 중" : "준비 중"}</span>
                </li>
              ))}
            </ul>
            {data && <p className="mt-4 font-mono text-[11px] text-faint">vigil-server v{data.version}</p>}
          </Card>
        </div>
      </Page>
    </>
  );
}
