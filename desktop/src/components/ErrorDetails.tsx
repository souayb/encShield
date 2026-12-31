import { useId, useState } from "react";
import { useLanguage } from "../lib/i18n";
import { presentError } from "../lib/localizedError";
import type { Message } from "../lib/messages";

export function TechnicalDetails({ detail }: { detail: string | null | undefined }) {
  const { t } = useLanguage();
  const id = useId();
  const [shownDetail, setShownDetail] = useState<string | null>(null);
  if (!detail) return null;
  const expanded = shownDetail === detail;

  return (
    <>
      {" "}<button type="button" className="link" aria-controls={id} aria-expanded={expanded}
        onClick={() => setShownDetail(expanded ? null : detail)}>{t("Technical details")}</button>
      <span id={id} hidden={!expanded} className={expanded ? "block whitespace-pre-wrap [overflow-wrap:anywhere]" : "hidden"}>
        {expanded ? detail : null}
      </span>
    </>
  );
}

export default function ErrorDetails({ error, fallback }: { error: string | null | undefined; fallback?: Message }) {
  const { language } = useLanguage();
  if (!error) return null;
  const { summary, detail } = presentError(language, error, fallback);
  return <span className="min-w-0">{summary}<TechnicalDetails detail={detail} /></span>;
}
