import { Link } from "@locksmith-hq/ui/link";
import { F } from "./facts";
import type { LegalDoc } from "./types";

const REPO = "https://github.com/locksmith-hq/locksmith";

// What may not be done with Locksmith Cloud and the agent gateway. Part of the terms of service (section 5).
export const ACCEPTABLE_USE: LegalDoc = {
  id: "acceptable-use",
  title: "Acceptable use policy",
  sections: [
    {
      title: "Scope",
      body: (
        <p>
          This policy is part of our <Link href="/terms/">terms of service</Link>. It applies to everyone who uses
          Locksmith Cloud, and to every agent and program that connects to it with your credentials. You are responsible
          for what your agents do through the Service.
        </p>
      ),
    },
    {
      title: "Credentials",
      body: (
        <ul className="legal-list">
          <li>Store and use only credentials you, or the organization you act for, are allowed to use.</li>
          <li>
            Do not use the Service to hold, trade or use credentials that were stolen, leaked or obtained by phishing.
          </li>
          <li>
            Do not use share links or the gateway to give someone a credential they are not allowed to have, or to get
            around the access controls of the service it belongs to.
          </li>
        </ul>
      ),
    },
    {
      title: "Agents and the gateway",
      body: (
        <ul className="legal-list">
          <li>
            Do not send requests through the gateway that break the law or the terms of the service you call, such as
            unauthorized access, scraping a service that forbids it, or sending spam.
          </li>
          <li>
            Do not use the gateway to attack, scan or flood a host or network you do not own or have permission to test.
          </li>
          <li>
            Do not use it to hide who you are from a service in order to evade its limits, bans or abuse controls.
          </li>
          <li>Do not run malware, or use the Service to deliver it or control it.</li>
        </ul>
      ),
    },
    {
      title: "The Service itself",
      body: (
        <ul className="legal-list">
          <li>
            Do not probe, scan or test the security of Locksmith Cloud except as our{" "}
            <Link href={`${REPO}/blob/main/SECURITY.md`}>security policy</Link> allows, and never against other
            customers&rsquo; workspaces or data.
          </li>
          <li>
            Do not get around plan limits, rate limits, holds or suspensions, or access the Service other than through
            its published interfaces.
          </li>
          <li>Do not put a load on the Service that harms others&rsquo; use of it.</li>
          <li>Do not create accounts in bulk or by automation, or share one account among several people.</li>
        </ul>
      ),
    },
    {
      title: "Content and conduct",
      body: (
        <ul className="legal-list">
          <li>
            Do not store or send content that is illegal, infringes others&rsquo; rights, or exploits or harms children.
          </li>
          <li>
            Do not put special categories of personal data (health, biometric and the like) or payment card numbers in
            names, descriptions or other fields that are not sealed secret values.
          </li>
          <li>Do not harass, threaten or impersonate others, including our staff.</li>
        </ul>
      ),
    },
    {
      title: "What we do about it",
      body: (
        <p>
          We may remove content, revoke an agent, put a workspace on hold or suspend an account that breaks this policy,
          as the terms of service describe. A hold never stops you from unlocking, reading or exporting your secrets.
          Report abuse of the Service to <F name="legalEmail" />.
        </p>
      ),
    },
  ],
};
