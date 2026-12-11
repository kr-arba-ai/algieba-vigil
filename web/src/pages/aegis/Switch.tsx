// On/off switch for one rule. Admins can flip it; others see the state.

import { useSetRuleEnabled } from "../../api/queries";
import type { RuleRow } from "../../api/types";
import { hasRole, useUser } from "../../lib/session";

export function RuleSwitch({ rule }: { rule: Pick<RuleRow, "id" | "title" | "enabled"> }) {
  const admin = hasRole(useUser(), "admin");
  const m = useSetRuleEnabled();
  const on = m.isPending ? !rule.enabled : rule.enabled;
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={`${rule.title} ${on ? "끄기" : "켜기"}`}
      title={admin ? (on ? "켜짐 · 눌러서 끄기" : "꺼짐 · 눌러서 켜기") : "관리자만 바꿀 수 있습니다"}
      disabled={!admin || m.isPending}
      onClick={(e) => {
        e.stopPropagation();
        m.mutate({ id: rule.id, enabled: !rule.enabled });
      }}
      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors disabled:cursor-not-allowed ${
        on ? "bg-gold" : "bg-line-strong"
      } ${admin ? "" : "opacity-60"}`}
    >
      <span className={`inline-block size-5 rounded-full bg-white shadow transition-transform ${on ? "translate-x-5.5" : "translate-x-0.5"}`} />
    </button>
  );
}
