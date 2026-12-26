import { Link } from "@locksmith-hq/ui/link";
import { F } from "./facts";
import type { LegalDoc } from "./types";

const REPO = "https://github.com/locksmith-hq/locksmith";

// The privacy policy: what Locksmith Cloud, this website, the docs site and the open-source software collect and
// send, and to whom. Every claim follows the code: the website's telemetry (pages.tsx, @locksmith/browser-telemetry),
// the waiting list (join.ts), the console session cookie (services/control-plane console_sessions), sealed values
// (packages/seal), agent sessions (migration 0040), deleted rows (migration 0028; Locksmith Cloud does not run the purge
// yet), deleting an account or a workspace (migration 0190, erasure.rs), the server's
// update check (update_check.rs) and MCP registry read (mcp_registry.rs), `smith self-update`, and the Enterprise usage
// report (locksmith-cloud backend/crates/server-ee/src/usage.rs). Providers are the
// sub-processors page's list. Change the page when the code changes.
export const PRIVACY: LegalDoc = {
  id: "privacy",
  title: "Privacy policy",
  sections: [
    {
      title: "Who we are",
      body: (
        <>
          <p>
            This policy covers Locksmith Cloud, www.withlocksmith.com and docs.withlocksmith.com, and the Locksmith
            software published in our <Link href={REPO}>open-source repository</Link>. The controller of the personal
            data it describes is <F name="entity" />, <F name="address" /> (&ldquo;Locksmith&rdquo;, &ldquo;we&rdquo;).
            Write to us about privacy at <F name="privacyEmail" />.
          </p>
          <p>
            When a company uses Locksmith Cloud for its team, the company decides what goes into its workspace, and we
            process that content for it as a processor under our <Link href="/dpa/">data processing agreement</Link>. If
            you are a member of someone else&rsquo;s workspace, ask its owner first about the data it holds.
          </p>
        </>
      ),
    },
    {
      title: "What we never do",
      body: (
        <ul className="legal-list">
          <li>Read your secret values: they are sealed before they reach our servers (see below).</li>
          <li>Sell or rent personal data, or share it for advertising.</li>
          <li>Run advertising or third-party analytics in the product, the website or the docs.</li>
          <li>Train AI models on your workspace content, or let a provider train on it.</li>
        </ul>
      ),
    },
    {
      title: "Locksmith Cloud: what we collect",
      body: (
        <>
          <p>When you use Locksmith Cloud, we hold:</p>
          <ul className="legal-list">
            <li>
              <strong>Your account:</strong> your email address, the name and picture you choose, how you sign in (email
              and password, Google or GitHub) and your two-factor authentication setting. Amazon Cognito keeps your
              password, hashed; we never see it. When you sign in with Google or GitHub, they send us your email address
              and an account id.
            </li>
            <li>
              <strong>Your workspace:</strong> the names of your workspaces, projects, environments, secrets, groups and
              bindings (the hosts a secret may be sent to), the members you invite and their roles, and the grants you
              give to people and agents.
            </li>
            <li>
              <strong>Secret values, sealed:</strong> the console and the <code>smith</code> CLI seal a value on your
              device to its environment&rsquo;s key before sending it, and our API stores only the sealed value. Our
              agent gateway opens a value in memory only to make a request your grants allow on an agent&rsquo;s behalf,
              or to re-seal it for a share link you create. It never stores, logs or returns the plain value to the
              agent.
            </li>
            <li>
              <strong>Agents and sessions:</strong> each agent&rsquo;s name, the program it runs in, the IP address and
              user agent it connects from, when it was last seen, and the calls it made through the gateway.
            </li>
            <li>
              <strong>The audit log:</strong> what people and agents did in your workspace and when. It is
              tamper-evident: entries are chained and signed, so they are kept as written.
            </li>
            <li>
              <strong>Email we send you:</strong> sign-in codes, invitations and the notifications you choose, sent
              through our email provider.
            </li>
            <li>
              <strong>Billing, once paid plans open:</strong> your plan, billing contact and invoices. Our payment
              provider takes the card or bank details; we never see or store them.
            </li>
            <li>
              <strong>Technical data:</strong> the console sends error reports and performance data the way the website
              does (see &ldquo;Error reports and performance data&rdquo;). Our servers send logs, traces and metrics to
              our monitoring provider. These carry ids of users, workspaces and requests and may carry IP addresses,
              never secret values: our code scrubs secret-shaped values and never logs request or response bodies.
            </li>
            <li>
              <strong>What you send us</strong> when you write to us for help.
            </li>
          </ul>
        </>
      ),
    },
    {
      title: "Locksmith Cloud: how we use it",
      body: (
        <>
          <p>We use this data to:</p>
          <ul className="legal-list">
            <li>
              run the service you signed up for: sign you in, keep your workspace, relay your agents&rsquo; requests;
            </li>
            <li>keep it secure: detect and stop abuse, investigate incidents, enforce our terms;</li>
            <li>send the email the service needs, and the notifications you turn on;</li>
            <li>bill paid plans and keep the records tax law requires;</li>
            <li>find and fix errors and slow pages;</li>
            <li>answer you when you write to us.</li>
          </ul>
          <p>
            Where the GDPR or UK GDPR applies, our legal bases are: performing our contract with you (running the
            service and billing), our legitimate interests (security, abuse prevention, error reports and monitoring,
            which we keep to what is needed and which never include secret values), your consent (the waiting list, and
            any notification you turn on), and legal obligations (tax and accounting records, and requests from
            authorities that the law requires us to answer).
          </p>
        </>
      ),
    },
    {
      title: "Who else processes it",
      body: (
        <p>
          A few providers process data for us: hosting, email, error reports, monitoring and, once paid plans open,
          payments. Each is bound by a contract that limits it to that work. The{" "}
          <Link href="/subprocessors/">sub-processors page</Link> lists them, what each receives and where. We also
          disclose data when the law requires it, to protect people&rsquo;s safety, or to a buyer if Locksmith is sold,
          who would be bound by this policy. The hosts your agents call through the gateway, and the MCP servers your
          workspace connects, are services you choose: what they receive is the request you or your agents make.
        </p>
      ),
    },
    {
      title: "Where data is kept",
      body: (
        <p>
          Locksmith Cloud runs in Amazon Web Services&rsquo; US East (N. Virginia) region, in the United States, and
          some providers process data in the United States too. When personal data from the European Economic Area, the
          United Kingdom or Switzerland goes there, we protect the transfer with the European Commission&rsquo;s
          standard contractual clauses (with the UK addendum and Swiss changes), or with the EU-U.S. Data Privacy
          Framework where the provider is certified under it.
        </p>
      ),
    },
    {
      title: "How long we keep it",
      body: (
        <>
          <ul className="legal-list">
            <li>Your account and workspace data: while your account and the workspace exist.</li>
            <li>
              A deleted workspace: access ends at once. An owner can undo it for 30 days; after that we erase it. What
              it was billed and its audit log stay.
            </li>
            <li>
              A deleted account: access ends at once, and each workspace where you are the only member is deleted with
              it. You can undo it for 30 days; after that we erase your name, email, picture, devices and sign-in
              methods. Audit logs then name you only by an internal id. A workspace you shared carries on without you
              and keeps what you added to it, and an invite it has open to your address until that ends; an undo does
              not bring you back to it, so ask for a new invite.
            </li>
            <li>
              Something you delete inside a workspace: it leaves every page and API at once and moves to a separate
              store that no read can return, so a mistaken deletion can be recovered. It is to be purged{" "}
              <F name="purgeAfter" /> after deletion. That purge does not run yet: until it does, the data stays in that
              store, at most until the workspace is erased. Write to <F name="privacyEmail" /> to have it purged sooner.
            </li>
            <li>
              Database backups: <F name="backupRetention" />.
            </li>
            <li>
              Logs, traces and error reports: <F name="telemetryRetention" />.
            </li>
            <li>Billing records: as long as tax and accounting law requires.</li>
            <li>The waiting list: see &ldquo;The waiting list&rdquo;.</li>
          </ul>
        </>
      ),
    },
    {
      title: "The waiting list",
      body: (
        <>
          <p>
            When you join the waiting list on this website or the docs site, we receive your email address and which of
            the two sites you joined from. We may send you a link to confirm the address. We use it only to email you
            when Locksmith Cloud opens. The list is kept in our own Amazon Web Services account, and the email is sent
            through our email provider.
          </p>
          <p>
            We keep your address until Locksmith Cloud opens and we have told you, then for{" "}
            <F name="waitlistRetention" />, or until you unsubscribe or ask us to remove it. Every email has an
            unsubscribe link. Write to <F name="privacyEmail" /> to see, correct or remove your address.
          </p>
        </>
      ),
    },
    {
      title: "Error reports and performance data",
      body: (
        <>
          <p>
            This section applies to www.withlocksmith.com and the Locksmith Cloud console; the docs site does not use
            Sentry. When error reporting is turned on, your browser sends Sentry, our error-tracking provider, a report
            of each error and performance data for each visit: the timing of the page load, of moving between pages and
            of the files and requests the page loads.
          </p>
          <p>
            A report holds the error or the timing, page and request addresses without their query or fragment, your
            browser&rsquo;s user agent, and a trail of what happened just before it: the elements you clicked (as page
            structure, not their text), messages the page wrote to the browser console, the pages you moved between and
            the addresses the page fetched. Everything is scrubbed for secret-shaped values before it leaves your
            browser. It holds no cookies and no request headers or bodies. Sentry receives your IP address with each
            report; our Sentry organization is set not to store it.
          </p>
          <p>
            Around an error, Sentry also records a session replay: a reconstruction of the page in the moments before
            the error. Every text and every input is masked and every image and video is blocked, so the replay shows
            the page&rsquo;s layout, not what you read or typed. Nothing is recorded for a visit with no error.
          </p>
        </>
      ),
    },
    {
      title: "Cookies and local storage",
      body: (
        <>
          <p>
            Neither www.withlocksmith.com nor docs.withlocksmith.com sets cookies of its own or runs analytics or
            advertising. Both keep your choice of the light or the dark theme in your browser&rsquo;s local storage, and
            the docs site also keeps which tab of a code example you picked (for example macOS or Linux). These values
            never leave your browser.
          </p>
          <p>
            The Locksmith Cloud console sets one cookie, <code>__Host-ls_session</code>, which keeps you signed in. It
            is strictly necessary, so it needs no consent, and it ends when you sign out or the session expires. The
            console keeps your display choices (theme, sidebar, the workspace and project you last opened, the setup
            guide's progress) and which sign-in method you used last in local storage; they never leave your browser.
            There are no analytics, advertising or tracking cookies, so there is no cookie banner.
          </p>
        </>
      ),
    },
    {
      title: "Hosting",
      body: (
        <p>
          Cloudflare serves this website and the docs site. Like any web host, it handles your IP address and the
          requests your browser makes in order to serve the pages, and it keeps them only as long as it needs to run and
          protect its network. Locksmith Cloud is served from Amazon Web Services.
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
              Once a day, it reads the public list of Locksmith releases from GitHub to tell owners about a newer
              version. Turn it off with <code>LOCKSMITH_UPDATE_CHECK=0</code>.
            </li>
            <li>
              Once a day, it reads the public list of servers in the official MCP Registry for the MCP server directory,
              and downloads the servers&rsquo; icons from the addresses the registry lists. Those are third-party hosts,
              which see the server&rsquo;s IP address and the user agent <code>locksmith-mcp-directory</code>. Turn both
              off with <code>LOCKSMITH_MCP_REGISTRY=0</code>.
            </li>
          </ul>
          <p>
            <code>smith self-update</code> and <code>smith doctor</code> read the release list from GitHub only when you
            run them. Logs, traces and metrics leave a server only for an OpenTelemetry collector you set yourself.
          </p>
          <p>
            An install with an online Enterprise licence sends a daily usage report to us: the licence id, an id for the
            install, seat counts and the version. It holds no names, emails or secrets, and your contract may let you
            turn it off (<code>LOCKSMITH_LICENSE_USAGE=off</code>). An offline install sends nothing: its owner exports
            the same report from the console and sends it to us at renewal.
          </p>
        </>
      ),
    },
    {
      title: "Security",
      body: (
        <p>
          Secret values are sealed on your device, keys are held in a key management service, connections use TLS with
          post-quantum key exchange, the database keeps each workspace&rsquo;s rows apart, and the audit log is
          tamper-evident. The <Link href="/dpa/">data processing agreement</Link> lists our security measures. Report a
          vulnerability through our <Link href={`${REPO}/blob/main/SECURITY.md`}>security policy</Link>.
        </p>
      ),
    },
    {
      title: "Your rights",
      body: (
        <>
          <p>
            Depending on where you live, you may have the right to see the personal data we hold about you, correct it,
            have it removed, take a copy in a portable format, object to or limit how we use it, and withdraw a consent
            you gave. Most of your workspace data can be seen, changed, exported and deleted in the console itself. A
            workspace owner can delete the workspace, and you can delete your account in your user settings; when your
            company manages your account, ask its administrator. For anything else, write to <F name="privacyEmail" />;
            we answer within one month. We may ask you to prove who you are first.
          </p>
          <p>
            If you are in the European Economic Area, the United Kingdom or Switzerland, you can also complain to your
            data protection authority. If you are in California, you have the rights the CCPA gives; we do not sell or
            share personal information, and we treat everyone the same whether or not they use their rights.
          </p>
        </>
      ),
    },
    {
      title: "Children",
      body: (
        <p>
          Locksmith is a tool for work and is not meant for anyone under 16. We do not knowingly collect personal data
          from children; if you think a child has given us some, write to <F name="privacyEmail" /> and we will remove
          it.
        </p>
      ),
    },
    {
      title: "Changes",
      body: (
        <p>
          We change this policy in our public repository, so every change is in its history. Before a change that
          matters takes effect, we email Locksmith Cloud account holders and say so in the console, at least 30 days
          ahead unless the law or a new feature&rsquo;s launch needs it sooner.
        </p>
      ),
    },
  ],
};
