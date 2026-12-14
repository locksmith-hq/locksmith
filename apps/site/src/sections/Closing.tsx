import { ArrowRight, Cloud, Gift, Server } from "lucide-react";
import { Link } from "@locksmith-hq/ui/link";
import { Wordmark } from "@locksmith-hq/ui/wordmark";
import { CLOSE, DOCS, REPO } from "../content";
import { Waitlist } from "../Waitlist";
import type { WaitlistProps } from "../Waitlist";

const STARTS = [Gift, Server, Cloud] as const;

const GROUPS = [
  [
    "Product",
    [
      ["Products", "/products/"],
      ["Pricing", "/pricing/"],
      ["Docs", DOCS],
    ],
  ],
  [
    "Open source",
    [
      ["GitHub", REPO],
      ["Licence", `${REPO}/blob/main/LICENSING.md`],
      ["Security policy", `${REPO}/blob/main/SECURITY.md`],
    ],
  ],
] as const;

// The page's last section, one screen: the promise and the action on the left, and on the right the three ways
// to start: free, on your own servers, or in the cloud.
export function Join(props: Pick<WaitlistProps, "joined" | "onJoined">) {
  return (
    <section id="join" aria-labelledby="join-h">
      <div className="wrap cols close">
        <div className="close-words side">
          <div className="head">
            <h2 id="join-h">{CLOSE.title}</h2>
            <p>{CLOSE.lead}</p>
          </div>
          <Waitlist {...props} />
        </div>
        <ul className="panel starts main" data-ui>
          {CLOSE.ways.map((x, i) => {
            const Icon = STARTS[i]!;
            return (
              <li key={x.name}>
                <span className="starts-icon">
                  <Icon aria-hidden="true" />
                </span>
                <strong>
                  {"href" in x ? (
                    <a className="starts-link" href={x.href}>
                      {x.name}
                      <ArrowRight aria-hidden="true" />
                    </a>
                  ) : (
                    x.name
                  )}
                </strong>
                <span>{x.text}</span>
              </li>
            );
          })}
        </ul>
      </div>
    </section>
  );
}

// The footer, on the inverse ground: the logo beside the link groups, then the small print.
export function Closing() {
  return (
    <footer className="closing">
      <div className="wrap">
        <div className="foot">
          <a href="/" aria-label="Locksmith, home" className="foot-logo">
            <Wordmark mark="left" size={16} />
          </a>
          {GROUPS.map(([title, links]) => (
            <nav key={title} aria-label={title}>
              <h2>{title}</h2>
              <ul>
                {links.map(([label, href]) => (
                  <li key={label}>
                    <Link href={href} external={href.startsWith("http")} className="text-current">
                      {label}
                    </Link>
                  </li>
                ))}
              </ul>
            </nav>
          ))}
        </div>
        <p className="foot-legal">© 2026 Locksmith. Pre-release software.</p>
      </div>
    </footer>
  );
}
