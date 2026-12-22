import { Link } from "@locksmith-hq/ui/link";

// The facts the legal pages need that only the owner can give: who Locksmith is in law, where to write, which law
// applies and how long data is kept. Each is null until the owner answers, and a page shows a null fact as its label
// in [CAPITALS AND BRACKETS]. While any is missing, every legal page carries a "Draft" notice, and legal.test.tsx
// checks that a page shows a gap only under that notice.
// The pages are drafts for counsel to review before Locksmith Cloud opens.
export const FACTS = {
  /** The company that runs Locksmith and is party to the terms, e.g. "Locksmith Ltd." */
  entity: "Locksmith",
  /** Its registered address, one line. */
  address: null,
  /** Where people write about privacy and data protection requests. */
  privacyEmail: "legal@withlocksmith.com",
  /** Where customers send legal notices and questions about these terms. */
  legalEmail: "legal@withlocksmith.com",
  /** The law that governs the terms and the DPA, e.g. "the laws of the State of Israel". */
  governingLaw: null,
  /** The courts that hear disputes, e.g. "the competent courts of Tel Aviv-Jaffa". */
  courts: null,
  /** How long a waiting list address is kept after Locksmith Cloud opens and we have told its owner. */
  waitlistRetention: "6 months",
  /** How long deleted Cloud data is kept before the purge removes it (the purge is not built yet, see Privacy). */
  purgeAfter: "30 days",
  /** How long production database backups are kept (`aurora_backup_retention_days` in the prod tfvars), e.g. "7 days". */
  backupRetention: "7 days",
  /** How long logs, traces and error reports are kept at Grafana Cloud and Sentry. */
  telemetryRetention: "14 days",
  /** Where our Grafana Cloud stack keeps data (its region in the Grafana Cloud portal), e.g. "United States". */
  grafanaRegion: "United States (us-east-1)",
  /** Where the production Upstash database runs (not created yet: pick it next to AWS us-east-1). */
  upstashRegion: "United States (us-east-1)",
  /** The date the published versions take effect, e.g. "1 February 2027". */
  effectiveDate: "1 February 2027",
} satisfies Record<string, string | null>;

export type FactName = keyof typeof FACTS;

/** The facts still missing. While any is, every legal page says it is a draft (sections/Legal.tsx). */
export const MISSING = (Object.keys(FACTS) as FactName[]).filter((k) => !FACTS[k]);

/** The legal pages are drafts until the owner has given every fact. */
export const DRAFT = MISSING.length > 0;

const LABELS: Record<FactName, string> = {
  entity: "LEGAL ENTITY NAME",
  address: "REGISTERED ADDRESS",
  privacyEmail: "PRIVACY CONTACT",
  legalEmail: "LEGAL CONTACT",
  governingLaw: "GOVERNING LAW",
  courts: "COURTS",
  waitlistRetention: "WAITING LIST RETENTION PERIOD",
  purgeAfter: "PURGE PERIOD",
  backupRetention: "BACKUP RETENTION",
  telemetryRetention: "LOG AND ERROR REPORT RETENTION",
  grafanaRegion: "GRAFANA CLOUD REGION",
  upstashRegion: "UPSTASH REGION",
  effectiveDate: "EFFECTIVE DATE",
};

/** The text of a fact, or its [LABEL] while the owner has not given it. */
export function fact(name: FactName): string {
  return FACTS[name] ?? `[${LABELS[name]}]`;
}

/** A fact in a page; an email address becomes a mailto link. */
export function F({ name }: { name: FactName }) {
  const value: string | null = FACTS[name];
  if (value && /^[^\s@]+@[^\s@]+$/.test(value)) return <Link href={`mailto:${value}`}>{value}</Link>;
  return <>{fact(name)}</>;
}

/** A pattern for any placeholder a page could still hold: a run of capitals in square brackets. */
export const PLACEHOLDER = /\[[A-Z][A-Z0-9 ,.'’()/&-]*\]/;
