import type { ReactNode } from "react";
import { Link } from "@locksmith-hq/ui/link";

const REPO = "https://github.com/locksmith-hq/locksmith";

// The privacy policy: what this website, the docs site and the open-source product send, and to whom. Every claim
// follows the code: the website's telemetry (pages.tsx, @locksmith/browser-telemetry), the waiting list (join.ts),
// the server's update check (update_check.rs) and MCP registry read (mcp_registry.rs), and `smith self-update`.
// The words in [brackets] are for the owner and legal review to fill in before this page is published.
const SECTIONS: { title: string; body: ReactNode }[] = [
  {
    title: "Who we are",
    body: (
      <p>
        This policy covers www.withlocksmith.com and docs.withlocksmith.com, and the Locksmith software published in our{" "}
        <Link href={REPO}>open-source repository</Link>. The controller of the personal data described here is [LEGAL
        ENTITY NAME], [REGISTERED ADDRESS]. Contact us about privacy at [PRIVACY CONTACT].
      </p>
    ),
  },
  {
    title: "The waiting list",
    body: (
      <>
        <p>
          When you join the waiting list on this website or the docs site, we receive your email address and which of
          the two sites you joined from. We may send you a link to confirm the address. We use it only to email you when
          Locksmith Cloud opens. The list is kept by [WAITING LIST PROVIDER] on our behalf.
        </p>
        <p>
          We keep your address until Locksmith Cloud opens and we have told you, or until you ask us to remove it,
          [RETENTION PERIOD]. Write to [PRIVACY CONTACT] to see, correct or remove it.
        </p>
      </>
    ),
  },
  {
    title: "Error reports and performance data from www.withlocksmith.com",
    body: (
      <>
        <p>
          This section applies to www.withlocksmith.com only; the docs site does not use Sentry. When the website is
          built with error reporting turned on, your browser sends Sentry, our error-tracking provider, a report of each
          error and performance data for each visit: the timing of the page load, of moving between pages and of the
          files and requests the page loads.
        </p>
        <p>
          A report holds the error or the timing, page and request addresses without their query or fragment, your
          browser&apos;s user agent, and a trail of what happened just before it: the elements you clicked (as page
          structure, not their text), messages the page wrote to the browser console, the pages you moved between and
          the addresses the page fetched. Everything is scrubbed for secret-shaped values before it leaves your browser.
          It holds no cookies, no request headers or bodies, and no user details. Sentry receives your IP address with
          each report; whether it keeps it depends on our Sentry project&apos;s settings. [SENTRY IP STORAGE SETTING]
        </p>
        <p>
          Around an error, Sentry also records a session replay: a reconstruction of the page in the moments before the
          error. Every text and every input is masked and every image and video is blocked, so the replay shows the
          page&apos;s layout, not what you read or typed. Nothing is recorded for a visit with no error.
        </p>
      </>
    ),
  },
  {
    title: "Cookies and local storage",
    body: (
      <p>
        Neither www.withlocksmith.com nor docs.withlocksmith.com sets cookies of its own or runs analytics or
        advertising. Both keep your choice of the light or the dark theme in your browser&apos;s local storage, and the
        docs site also keeps which tab of a code example you picked (for example macOS or Linux). These values never
        leave your browser.
      </p>
    ),
  },
  {
    title: "Hosting",
    body: (
      <p>
        Cloudflare serves this website and the docs site. Like any web host, it handles your IP address and the requests
        your browser makes in order to serve the pages. [CLOUDFLARE LOG RETENTION AND TERMS LINK]
      </p>
    ),
  },
  {
    title: "The software you run yourself",
    body: (
      <>
        <p>
          The <code>smith</code> CLI, <code>locksmithd</code>, the desktop app and a self-hosted install send no usage
          data, analytics or crash reports to us. Your secrets, projects and audit log stay on your machines and
          servers.
        </p>
        <p>
          A self-hosted server makes these requests. Apart from the address the request comes from, they carry nothing
          about the install:
        </p>
        <ul className="legal-list">
          <li>
            Once a day, it reads the public list of Locksmith releases from GitHub to tell owners about a newer version.
            Turn it off with <code>LOCKSMITH_UPDATE_CHECK=0</code>.
          </li>
          <li>
            Once a day, it reads the public list of servers in the official MCP Registry for the MCP server directory,
            and downloads the servers&apos; icons from the addresses the registry lists. Those are third-party hosts,
            which see the server&apos;s IP address and the user agent <code>locksmith-mcp-directory</code>. Turn both
            off with <code>LOCKSMITH_MCP_REGISTRY=0</code>.
          </li>
        </ul>
        <p>
          <code>smith self-update</code> and <code>smith doctor</code> read the release list from GitHub only when you
          run them. Logs, traces and metrics leave a server only for an OpenTelemetry collector you set yourself.
        </p>
        <p>
          An install with an online Enterprise licence sends a daily usage report to us: the licence id, an id for the
          install, seat counts and the version. It holds no names, emails or secrets, and your contract may let you turn
          it off.
        </p>
      </>
    ),
  },
  {
    title: "Locksmith Cloud",
    body: <p>Locksmith Cloud is not open yet. It will have its own terms and privacy notice when it opens.</p>,
  },
  {
    title: "Your rights",
    body: (
      <p>
        Depending on where you live, you may have the right to see, correct, remove or move your personal data, and to
        object to or limit how we use it. Write to [PRIVACY CONTACT]. You can also complain to your data protection
        authority. [LEGAL BASIS AND INTERNATIONAL TRANSFERS, FOR LEGAL REVIEW]
      </p>
    ),
  },
  {
    title: "Changes",
    body: (
      <p>
        We change this policy in our public repository, so every change is in its history. Last updated: [EFFECTIVE
        DATE].
      </p>
    ),
  },
];

export function Privacy() {
  return (
    <section id="privacy" aria-labelledby="privacy-h">
      <div className="wrap">
        <div className="head">
          <h1 id="privacy-h">Privacy policy</h1>
        </div>
        <div className="legal">
          {SECTIONS.map((s) => (
            <section key={s.title} aria-label={s.title}>
              <h2>{s.title}</h2>
              {s.body}
            </section>
          ))}
        </div>
      </div>
    </section>
  );
}
