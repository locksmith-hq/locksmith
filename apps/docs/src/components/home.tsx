import {
  ArrowRight,
  Bot,
  Cloud,
  KeyRound,
  Network,
  ScrollText,
  Server,
  ShieldCheck,
  Terminal,
  Users,
} from "lucide-react";
import { Item, ItemContent, ItemDescription, ItemMedia, ItemTitle } from "@locksmith-hq/ui/item";
import { Mark } from "@locksmith-hq/ui/mark";

import { SECTIONS } from "../nav";
import { pageAt } from "../pages";
import { href } from "../site";
import { Waitlist } from "./waitlist";
import type { PageMeta } from "../types";

const START = [
  {
    route: "/get-started/introduction/",
    icon: KeyRound,
    title: "Start here",
    text: "What Locksmith does and how the parts fit.",
  },
  {
    route: "/self-hosting/quick-start/",
    icon: Server,
    title: "Run it yourself",
    text: "Start Locksmith on your own server with Docker Compose.",
  },
  {
    route: "/get-started/connect-an-agent/",
    icon: Bot,
    title: "Connect an agent",
    text: "Claude Code, Cursor, Codex and other agents, without keys.",
  },
];

const ICONS = {
  "get-started": KeyRound,
  secrets: ScrollText,
  "agent-gateway": Network,
  "users-and-access": Users,
  "self-hosting": Server,
  reference: Terminal,
  security: ShieldCheck,
} as const;

/** The docs home page: where to start, then every section with its first pages. */
export function Home({ page }: { page: PageMeta }) {
  return (
    <div className="doc-home">
      <section className="doc-home-hero">
        <Mark size={56} aria-hidden />
        <div>
          <h1 className="doc-home-title">{page.title}</h1>
          <p className="doc-lead">{page.description}</p>
        </div>
      </section>

      <div className="doc-home-start">
        {START.map(({ route, icon: Icon, title, text }) => (
          <Item key={route} variant="outline" asChild>
            <a href={href(route)}>
              <ItemMedia variant="icon">
                <Icon />
              </ItemMedia>
              <ItemContent>
                <ItemTitle>{title}</ItemTitle>
                <ItemDescription>{text}</ItemDescription>
              </ItemContent>
              <ArrowRight className="doc-home-arrow" aria-hidden />
            </a>
          </Item>
        ))}
      </div>

      <Waitlist />

      <h2 className="doc-home-h2">Browse the docs</h2>
      <div className="doc-home-sections">
        {SECTIONS.map((s) => {
          const Icon = ICONS[s.id as keyof typeof ICONS] ?? Cloud;
          const all = s.groups.flatMap((g) => g.items.map((i) => i.route));
          const routes = all.slice(0, 5);
          return (
            <section key={s.id} className="doc-home-section" aria-labelledby={`home-${s.id}`}>
              <h3 id={`home-${s.id}`}>
                <Icon aria-hidden />
                <a href={href(routes[0]!)}>{s.title}</a>
              </h3>
              <p>{s.blurb}</p>
              <ul>
                {routes.map((r) => (
                  <li key={r}>
                    <a href={href(r)}>{pageAt(r)?.nav ?? r}</a>
                  </li>
                ))}
                {all.length > routes.length ? (
                  <li>
                    <a href={href(all[routes.length]!)} className="doc-home-more">
                      {all.length - routes.length} more in {s.title}
                    </a>
                  </li>
                ) : null}
              </ul>
            </section>
          );
        })}
      </div>
    </div>
  );
}
