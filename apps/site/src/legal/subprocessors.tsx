import { Link } from "@locksmith-hq/ui/link";
import { F, fact } from "./facts";
import type { LegalDoc } from "./types";

// The providers that process personal data for Locksmith Cloud. The list follows the stack in locksmith-cloud
// (infra/tofu: AWS us-east-1 with Aurora, Cognito, KMS, Lambda, SQS; mail.tf for Resend; observability.tf for Grafana
// Cloud and Sentry; gateway.tf for Upstash; the billing provider seam for Stripe) and this repository (Cloudflare
// Workers for the website and docs). A new provider goes here, and is announced, before it receives data.
const SUBPROCESSORS: { name: string; purpose: string; data: string; location: string }[] = [
  {
    name: "Amazon Web Services, Inc.",
    purpose:
      "Hosting of Locksmith Cloud: servers, database and backups, sign-in (Amazon Cognito), key management, queues, and the waiting list",
    data: "All Locksmith Cloud data (secret values only sealed), and waiting list addresses",
    location: "United States (US East, N. Virginia)",
  },
  {
    name: "Cloudflare, Inc.",
    purpose: "DNS for withlocksmith.com, and hosting of the website and the docs site",
    data: "IP addresses and requests of visitors",
    location: "Global network",
  },
  {
    name: "Plus Five Five, Inc. (Resend)",
    purpose: "Sending email: sign-in codes, invitations, notifications and waiting list messages",
    data: "Email addresses and the content of those messages",
    location: "United States",
  },
  {
    name: "Functional Software, Inc. (Sentry)",
    purpose: "Error reports and performance data from the console and the website",
    data: "Scrubbed technical data, page addresses, user agents and IP addresses",
    location: "United States",
  },
  {
    name: "Grafana Labs, Inc.",
    purpose: "Logs, traces, metrics and alerts for Locksmith Cloud",
    data: "Ids of users, workspaces and requests, technical data and IP addresses; never secret values",
    location: fact("grafanaRegion"),
  },
  {
    name: "Upstash, Inc.",
    purpose: "Short-lived store for the agent gateway, shared between its instances",
    data: "Short-lived credentials the gateway issues to agents, until they expire",
    location: fact("upstashRegion"),
  },
  {
    name: "Stripe, Inc.",
    purpose: "Payments for paid plans, once they open",
    data: "Billing contact, plan and payment details (card details are held by Stripe only)",
    location: "United States",
  },
];

export const SUBPROCESSORS_DOC: LegalDoc = {
  id: "subprocessors",
  title: "Sub-processors",
  sections: [
    {
      title: "Providers",
      body: (
        <>
          <p>
            These providers process personal data for Locksmith Cloud, each under a contract that limits it to the work
            listed and holds it to data protection terms at least as protective as our{" "}
            <Link href="/dpa/">data processing agreement</Link>.
          </p>
          <div className="legal-table">
            <table>
              <thead>
                <tr>
                  <th scope="col">Provider</th>
                  <th scope="col">What it does for us</th>
                  <th scope="col">Data it processes</th>
                  <th scope="col">Where</th>
                </tr>
              </thead>
              <tbody>
                {SUBPROCESSORS.map((s) => (
                  <tr key={s.name}>
                    <th scope="row">{s.name}</th>
                    <td>{s.purpose}</td>
                    <td>{s.data}</td>
                    <td>{s.location}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      ),
    },
    {
      title: "Services you choose",
      body: (
        <p>
          Some services receive data because you choose them, and are not our sub-processors: Google or GitHub when you
          sign in with them, and the hosts and MCP servers your agents reach through the gateway. What they receive, and
          how they use it, is governed by your own terms with them.
        </p>
      ),
    },
    {
      title: "Changes",
      body: (
        <p>
          We tell customers at least 30 days before a new sub-processor starts processing their personal data: by email
          to workspace owners on paid plans who ask for notices, and on this page. Write to <F name="privacyEmail" /> to
          ask for notices, or to object to a new sub-processor as the data processing agreement describes.
        </p>
      ),
    },
  ],
};
