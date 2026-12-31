import { Link } from "@locksmith-hq/ui/link";
import { F } from "./facts";
import type { LegalDoc } from "./types";

const REPO = "https://github.com/locksmith-hq/locksmith";

// The terms of service for Locksmith Cloud and self-hosted Enterprise licences. Where the terms describe the product,
// they follow the code: unlock, export and reading never depend on billing or a licence (AGENTS.md security rules,
// holds.rs), an expired licence falls back to the free product (LICENSING.md), secret values are sealed (packages/seal),
// acceptance is recorded per version (crate::terms, migration 0101), and the Enterprise usage report is
// locksmith-cloud backend/crates/server-ee/src/usage.rs (online daily, offline "Export usage"). Section numbers cited in
// the text are checked by legal.test.tsx.
// A draft for counsel to review before Locksmith Cloud opens.
export const TERMS: LegalDoc = {
  id: "terms",
  title: "Terms of service",
  numbered: true,
  sections: [
    {
      title: "These terms",
      body: (
        <>
          <p>
            These terms are an agreement between you and <F name="entity" />, <F name="address" />{" "}
            (&ldquo;Locksmith&rdquo;, &ldquo;we&rdquo;). They cover Locksmith Cloud (the hosted console, API and agent
            gateway), licences for the self-hosted Enterprise edition, and our websites (together, the
            &ldquo;Service&rdquo;). If you accept them for a company or another organization, you confirm you may bind
            it, and &ldquo;you&rdquo; means that organization.
          </p>
          <p>
            You accept these terms when you tick the box that the console shows after you sign in, or when you sign an
            order form that refers to them. Our <Link href="/privacy/">privacy policy</Link>,{" "}
            <Link href="/acceptable-use/">acceptable use policy</Link> and{" "}
            <Link href="/dpa/">data processing agreement</Link> are part of them. An order form you sign with us wins
            over these terms where the two differ.
          </p>
          <p>
            The Locksmith software in our <Link href={REPO}>open-source repository</Link> is licensed under its own
            licences (AGPL-3.0 and Apache-2.0, see LICENSING.md). These terms do not limit any right those licences give
            you; they apply when you use the Service we run or buy a licence from us.
          </p>
        </>
      ),
    },
    {
      title: "Your account and workspaces",
      body: (
        <>
          <p>
            You must be at least 16 to create an account, and give us a real email address that you control. Keep your
            password, your second factor and your agents&rsquo; credentials safe; you are responsible for what is done
            with them. Tell us at once at <F name="legalEmail" /> if you think someone else has used them.
          </p>
          <p>
            Every account has a personal workspace. A workspace for an organization is controlled by its owners: they
            invite and remove members, set roles and grants, and decide what happens to the workspace&rsquo;s content.
            If you join an organization&rsquo;s workspace, its owners can see what you do there in the audit log.
          </p>
        </>
      ),
    },
    {
      title: "Your content",
      body: (
        <>
          <p>
            Everything you or your agents put into the Service, including secrets, their names and the audit log of your
            workspace, is &ldquo;Your Content&rdquo;. You own it. You give us the right to host, copy, transmit and
            process Your Content only to run the Service for you, to keep it secure, and as the law requires.
          </p>
          <p>
            The console and the <code>smith</code> CLI seal secret values on your device before they reach us, and our
            API stores only sealed values. Our agent gateway opens a value in memory only to make a request your grants
            allow on an agent&rsquo;s behalf. We do not look at Your Content except to keep the Service running and
            secure, when you ask us to help, or when the law requires it.
          </p>
          <p>
            You are responsible for having the right to put Your Content into the Service, and for the personal data in
            it. Where we process personal data in Your Content, the <Link href="/dpa/">data processing agreement</Link>{" "}
            applies.
          </p>
        </>
      ),
    },
    {
      title: "Agents and the services they reach",
      body: (
        <>
          <p>
            Locksmith lets AI agents and other software use your credentials without holding them: the agent gateway
            makes requests on an agent&rsquo;s behalf to the hosts and MCP servers your bindings and grants allow, and
            writes each one to your audit log. We do not run or provide the agents or their AI models.
          </p>
          <p>
            You decide which agents may connect and what they may do, and you are responsible for their requests as if
            you made them. The services your agents reach are provided by others under their own terms, which you must
            follow; we are not responsible for them, for what they do with the requests, or for an agent acting in a way
            you did not expect. Grants, policies, holds and revocation are tools to limit agents; set them for the risk
            you accept.
          </p>
        </>
      ),
    },
    {
      title: "Acceptable use",
      body: (
        <p>
          You must use the Service lawfully and follow our <Link href="/acceptable-use/">acceptable use policy</Link>.
          You must not resell the Service as it is without our written agreement, or use it to build a competing hosted
          service from our private code. The open-source licences, not this section, govern what you do with the
          open-source code.
        </p>
      ),
    },
    {
      title: "Plans, fees and payment",
      body: (
        <>
          <p>
            The Free plan costs nothing. Paid plans are billed in advance for each month or year, through our payment
            provider, at the prices shown when you subscribe or in your order form. Prices exclude taxes, which you pay
            unless you give us a valid exemption. Subscriptions renew for the same period until you cancel; cancel any
            time, and the plan runs to the end of the period you paid for. Fees are not refundable unless these terms or
            the law say otherwise.
          </p>
          <p>
            We may change prices for the next renewal by telling you at least 30 days before it. Seats or usage over
            your plan&rsquo;s limits are billed as your plan or order form says.
          </p>
          <p>
            If a renewal payment is declined three times, or is still unpaid when our payment provider stops trying, we
            lock the workspace until it is paid: nothing can be added or edited in it, and its agents stop. You can
            still revoke access, remove members and delete the workspace, and the lock itself deletes nothing. Whatever
            the state of your bill or licence, you can always sign in, unlock, read and export your secrets: billing
            never locks you out of them.
          </p>
        </>
      ),
    },
    {
      title: "Self-hosted Enterprise licences",
      body: (
        <>
          <p>
            An Enterprise licence lets you run the Enterprise features of the Locksmith server on your own
            infrastructure, for the seats, features and term in your licence file, for your own internal use. The
            licence file is checked offline. We count seats rather than block them: use over your seats is billed at
            renewal or as your order form says.
          </p>
          <p>
            An install with an online licence sends us a daily usage report (licence id, install id, seat counts and
            version, never names, emails or secrets); an offline install exports the same report from the console for
            you to send us at renewal. When a licence expires, the install keeps running as the free product after a
            grace period; nothing is locked and no data is lost.
          </p>
          <p>
            You run and secure the infrastructure, apply updates, and keep your own backups. Support is as your order
            form says.
          </p>
        </>
      ),
    },
    {
      title: "Beta and preview features",
      body: (
        <p>
          Locksmith is in beta: releases below 1.0 may change in ways that are not backwards compatible. Features we
          mark as beta, preview or early access are offered to try, may change or end, and are not covered by any
          service level or support commitment. Use them with that in mind.
        </p>
      ),
    },
    {
      title: "Availability, changes and support",
      body: (
        <p>
          We work to keep the Service available and fast, but we do not promise it will be uninterrupted or free of
          errors unless an order form gives a service level. We improve the Service all the time; if we remove a feature
          you pay for in a way that matters to you, we tell you at least 30 days ahead and you may cancel and get back
          the unused part of your fees. Support is by email and through our repository, and as your plan or order form
          says.
        </p>
      ),
    },
    {
      title: "Security",
      body: (
        <p>
          We protect the Service and Your Content with the measures in the{" "}
          <Link href="/dpa/">data processing agreement</Link>, and tell you without undue delay if a security incident
          affects Your Content. Report vulnerabilities as our{" "}
          <Link href={`${REPO}/blob/main/SECURITY.md`}>security policy</Link> says; research that follows it is welcome.
        </p>
      ),
    },
    {
      title: "Holds and suspension",
      body: (
        <>
          <p>
            We may put a workspace on hold, or suspend an account, if it breaks the acceptable use policy, puts the
            Service or others at risk, or if the law requires it. Where we can, we tell you first and give you a chance
            to fix the problem; where the risk is urgent we act first and tell you as soon as we can.
          </p>
          <p>
            A hold stops changes, agents and the gateway. It never stops you from signing in, unlocking, reading or
            exporting your secrets, unless a court or the law orders otherwise. We lift a hold once the problem is
            fixed.
          </p>
        </>
      ),
    },
    {
      title: "Ending the agreement",
      body: (
        <>
          <p>
            You may stop using the Service at any time: delete a workspace you own, or your account, in the console.
            Deleting your account also deletes each workspace where you are the only member; if you are the only owner
            of a workspace with other members, first make someone else an owner or delete it. Export what you need
            first: deleting ends access, and a workspace&rsquo;s subscription, at once and without a refund, though you
            can undo it for 30 days. Either of us may end these terms if the other materially breaks them and does not
            fix the breach within 30 days of being told. We may also end them, or stop offering Locksmith Cloud, with 90
            days&rsquo; notice, and refund the unused part of any prepaid fees.
          </p>
          <p>
            When the agreement ends in another way, you have 30 days to export Your Content; then we delete it as the{" "}
            <Link href="/privacy/">privacy policy</Link> describes. Sections 3, 6 (for amounts owed), 13 to 17, 19 and
            20 survive.
          </p>
        </>
      ),
    },
    {
      title: "Confidentiality",
      body: (
        <p>
          Each of us keeps the other&rsquo;s non-public information confidential, uses it only for this agreement, and
          shares it only with people and providers who need it and are bound to keep it confidential. This does not
          cover information that is public, already known, independently developed or rightfully received from someone
          else, or disclosure the law requires (with notice to the other where allowed).
        </p>
      ),
    },
    {
      title: "Our rights and your feedback",
      body: (
        <p>
          We and our licensors own the Service, its private code and the Locksmith name and marks. Apart from the rights
          in these terms and the open-source licences, we give you no rights in them. If you send us ideas or feedback,
          we may use them without owing you anything; your feedback does not make you responsible for what we do with
          it.
        </p>
      ),
    },
    {
      title: "Warranties and disclaimers",
      body: (
        <p>
          Each of us confirms it may enter into this agreement. For paid plans, we confirm the Service will work
          materially as its documentation describes; if it does not, we will fix it or, if we cannot, you may end the
          plan and get back the unused part of your fees. Otherwise, and to the extent the law allows, the Service is
          provided &ldquo;as is&rdquo;, without other warranties, including of merchantability, fitness for a purpose or
          non-infringement. The Free plan, beta features and the open-source software come with no warranty at all.
        </p>
      ),
    },
    {
      title: "Limits of liability",
      body: (
        <>
          <p>
            Neither of us is liable for indirect, incidental, special or consequential damages, or for lost profits,
            revenue or data, even if told they were possible. Each party&rsquo;s total liability under these terms is
            limited to the fees you paid us in the 12 months before the claim arose, or USD 100 if that is more.
          </p>
          <p>
            These limits do not apply to your payment obligations, to either party&rsquo;s indemnities in section 17, to
            fraud, gross negligence or wilful misconduct, or to anything the law does not allow to be limited.
          </p>
        </>
      ),
    },
    {
      title: "Indemnities",
      body: (
        <>
          <p>
            We will defend you against a third-party claim that a paid Service, as we provide it, infringes their
            intellectual property, and pay what a court awards or we agree to in a settlement. We may instead change the
            Service so it no longer infringes, get you the right to keep using it, or end the plan and refund the unused
            fees. This does not cover claims caused by Your Content, your agents, the open-source software, or a
            combination with things we did not provide.
          </p>
          <p>
            You will defend us against a third-party claim arising from Your Content, your agents&rsquo; requests, or
            your breach of the acceptable use policy, and pay what a court awards or you agree to in a settlement.
          </p>
          <p>
            The party claiming must tell the other promptly, let it control the defence and settlement (no settlement
            may admit fault for, or bind, the party claiming without its consent), and give reasonable help.
          </p>
        </>
      ),
    },
    {
      title: "Changes to these terms",
      body: (
        <p>
          We publish these terms in our public repository, so every change is in its history. Before a change that
          matters takes effect, we tell account holders by email and in the console at least 30 days ahead, unless the
          law needs it sooner. If you keep using the Service after it takes effect, you accept the new terms; if you do
          not, you may cancel and get back the unused part of your fees. We record which version of the terms you
          accepted, and when.
        </p>
      ),
    },
    {
      title: "Law and disputes",
      body: (
        <p>
          These terms are governed by <F name="governingLaw" />, without its conflict of law rules. Before going to
          court, we will each try for 30 days to settle a dispute by talking. <F name="courts" /> have exclusive
          jurisdiction, though either of us may seek urgent relief in any court that has jurisdiction. If you are a
          consumer, you keep the protection of the law of the country where you live.
        </p>
      ),
    },
    {
      title: "General",
      body: (
        <ul className="legal-list">
          <li>
            Neither of us may transfer this agreement without the other&rsquo;s consent, except to a successor of its
            business that takes on its obligations.
          </li>
          <li>Neither of us is responsible for delays caused by events beyond its reasonable control.</li>
          <li>
            You must not use the Service in breach of export control or sanctions laws, or from a country or for a
            person those laws restrict.
          </li>
          <li>
            We send notices to your account email; send yours to <F name="legalEmail" />.
          </li>
          <li>
            If a part of these terms cannot be enforced, the rest still applies. Not enforcing a right is not giving it
            up. These terms, with the documents they name, are the whole agreement about the Service.
          </li>
        </ul>
      ),
    },
  ],
};
