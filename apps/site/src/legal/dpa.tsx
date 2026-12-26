import { Link } from "@locksmith-hq/ui/link";
import { F } from "./facts";
import type { LegalDoc } from "./types";

// The data processing agreement (GDPR Art. 28, UK GDPR, CCPA service provider terms) for Locksmith Cloud. Annex 2's
// measures follow the code: browser sealing (packages/seal, ls-envelope), X-Wing seal keys and PQ TLS (post-quantum
// PR #928), KMS-wrapped keys, row-level security (every product table), the hash-chained signed audit ledger, holds,
// telemetry scrubbing (no-secrets-in-telemetry), gitleaks, cargo-deny, Trivy and image attestations (release guide).
// Deletion follows migrations 0028 and 0190; Locksmith Cloud does not run the purge of single deleted
// items yet. A draft for counsel to review.
export const DPA: LegalDoc = {
  id: "dpa",
  title: "Data processing agreement",
  numbered: true,
  sections: [
    {
      title: "Scope and roles",
      body: (
        <>
          <p>
            This agreement is part of our <Link href="/terms/">terms of service</Link> between the customer
            (&ldquo;you&rdquo;) and <F name="entity" /> (&ldquo;Locksmith&rdquo;, &ldquo;we&rdquo;). It applies when we
            process personal data in Your Content on your behalf in Locksmith Cloud. You are the controller (or a
            processor acting for your controller), and we are your processor (or sub-processor). Annex 1 describes the
            processing.
          </p>
          <p>
            &ldquo;Data protection law&rdquo; means the laws that apply to that processing, such as the EU GDPR, the UK
            GDPR and Data Protection Act 2018, the Swiss Federal Act on Data Protection and the California Consumer
            Privacy Act. Terms such as &ldquo;personal data&rdquo;, &ldquo;processing&rdquo; and &ldquo;personal data
            breach&rdquo; have the meaning those laws give them. Where this agreement and the terms differ about
            personal data, this agreement wins.
          </p>
          <p>
            Personal data we process as a controller, such as account and billing data, is covered by our{" "}
            <Link href="/privacy/">privacy policy</Link>, not by this agreement.
          </p>
        </>
      ),
    },
    {
      title: "Processing on your instructions",
      body: (
        <p>
          We process the personal data only on your documented instructions: the terms, this agreement, and what you and
          your users do in the Service. We tell you if we believe an instruction breaks data protection law. We do not
          sell or share it, use it for our own purposes, or combine it with other data, except as data protection law
          allows a processor to (for example to keep the Service secure). You are responsible for having a lawful basis
          for the processing and for the instructions you give.
        </p>
      ),
    },
    {
      title: "Our people",
      body: (
        <p>
          Only staff and contractors who need access to run or support the Service get it, with the least access the
          task needs, and each is bound to keep the data confidential.
        </p>
      ),
    },
    {
      title: "Security",
      body: (
        <p>
          We keep the technical and organizational measures in Annex 2, which protect the data against accidental or
          unlawful destruction, loss, change, disclosure or access. We may improve them, but never lower the overall
          protection they give.
        </p>
      ),
    },
    {
      title: "Sub-processors",
      body: (
        <>
          <p>
            You authorize us to use the sub-processors on our <Link href="/subprocessors/">sub-processors page</Link>.
            We bind each one by written contract to data protection terms at least as protective as these, and we remain
            responsible for its work.
          </p>
          <p>
            We tell you at least 30 days before a new sub-processor starts processing your personal data, as that page
            describes. You may object on reasonable data protection grounds within that time by writing to{" "}
            <F name="privacyEmail" />. We will then work with you in good faith on an alternative; if we cannot find
            one, you may end the affected part of the Service and we will refund the fees you prepaid for it.
          </p>
        </>
      ),
    },
    {
      title: "Helping with requests from individuals",
      body: (
        <p>
          The console lets you find, export, correct and delete the personal data in your workspace. If an individual
          writes to us about data in your workspace, we send them to you and do not answer for you unless you ask us to.
          Where you cannot answer a request with the console, we help you as far as we reasonably can.
        </p>
      ),
    },
    {
      title: "Personal data breaches",
      body: (
        <p>
          We tell you without undue delay, and no later than 72 hours after we become aware of a personal data breach
          affecting your personal data. We give you what we know of its nature, the data and people affected, the likely
          consequences and what we are doing about it, and update you as we learn more. We take reasonable steps to
          contain it and limit the harm. Our notice is not an admission of fault.
        </p>
      ),
    },
    {
      title: "Impact assessments and authorities",
      body: (
        <p>
          We give you the information you reasonably need for a data protection impact assessment or a prior
          consultation with a supervisory authority about the Service, and cooperate with a supervisory authority when
          it asks.
        </p>
      ),
    },
    {
      title: "Deletion and return",
      body: (
        <>
          <p>
            You can export Your Content at any time while the agreement runs, and for 30 days after it ends, unless you
            ended it by deleting the workspace: export before you delete, or undo the deletion to export. Secret values
            are exported on your own device, where your keys open them.
          </p>
          <p>
            When you delete a workspace, access to it ends at once, an owner can undo that for 30 days, and then we
            erase it. We keep its billing records and its audit log, in which a person whose account is erased is an
            internal id only. When the agreement ends, we delete the workspace once the export window closes. A single
            item you delete moves at once to a separate store that no read can return, and is to be purged{" "}
            <F name="purgeAfter" /> later. That purge does not run yet; until it does, the item stays in that store,
            protected as Annex 2 describes, at most until the workspace is erased, and we will purge it sooner when you
            ask in writing. Database backups roll off within <F name="backupRetention" />. We may keep data longer only
            where the law requires it, and then only for that purpose.
          </p>
        </>
      ),
    },
    {
      title: "Audits",
      body: (
        <p>
          We make available the information needed to show we meet this agreement: on request, answers to a reasonable
          security questionnaire once a year, and any independent audit reports we have. If that is not enough, or a
          supervisory authority requires it, you may audit us, by an independent auditor bound to confidentiality, once
          in any 12 months, with 30 days&rsquo; notice, during business hours and without disrupting the Service or
          seeing other customers&rsquo; data. Each party bears its own costs.
        </p>
      ),
    },
    {
      title: "International transfers",
      body: (
        <>
          <p>
            We process the data in the United States (Annex 1). For personal data from the European Economic Area, this
            agreement incorporates the standard contractual clauses adopted by Commission Implementing Decision (EU)
            2021/914, Module 2 (controller to processor) or Module 3 (processor to processor), with you as the data
            exporter and us as the data importer; the optional docking clause 7 and option 2 of clause 9 (general
            authorization, with the notice period in section 5) apply, clause 11&rsquo;s optional wording does not, and
            the clauses are governed by Irish law and the courts of Ireland. Annexes 1 and 2 of this agreement complete
            the clauses&rsquo; annexes.
          </p>
          <p>
            For personal data from the United Kingdom, the UK Information Commissioner&rsquo;s International Data
            Transfer Addendum applies to those clauses; for Switzerland, the clauses apply with the Federal Act on Data
            Protection in place of the GDPR and the Federal Data Protection and Information Commissioner as authority.
            Where a sub-processor is certified under the EU-U.S. Data Privacy Framework, we may rely on that as well.
          </p>
          <p>
            If a public authority asks us for your personal data, we refuse unless the law compels us, narrow the
            request as far as we can, and tell you first unless the law forbids it. Secret values are sealed, so we
            cannot hand over their contents.
          </p>
        </>
      ),
    },
    {
      title: "California",
      body: (
        <p>
          For personal information under the California Consumer Privacy Act, we are your service provider. We do not
          sell or share it, retain, use or disclose it outside the direct business relationship with you or for any
          purpose other than providing the Service, or combine it with other personal information except as the law
          allows. We tell you if we can no longer meet these duties, and you may take reasonable steps to stop
          unauthorized use.
        </p>
      ),
    },
    {
      title: "Liability and duration",
      body: (
        <p>
          The limits of liability in the terms of service apply to this agreement. It lasts as long as we process
          personal data for you, and ends when that data is purged.
        </p>
      ),
    },
    {
      title: "Annex 1: the processing",
      body: (
        <ul className="legal-list">
          <li>
            <strong>Subject and purpose:</strong> running Locksmith Cloud for you: storing secrets and workspace data,
            relaying your agents&rsquo; requests, keeping the audit log, sending the email the Service needs, and
            keeping it secure.
          </li>
          <li>
            <strong>Nature:</strong> storage, transmission, retrieval, organization, logging and deletion, continuously
            while the agreement runs.
          </li>
          <li>
            <strong>People:</strong> your users and invited members, and the people who operate your agents; anyone
            whose personal data you put into secrets or names.
          </li>
          <li>
            <strong>Data:</strong> names, email addresses, pictures, roles and group membership; agent names, IP
            addresses and user agents; the audit log of actions; and any personal data you put into secret values
            (sealed) or names.
          </li>
          <li>
            <strong>Special categories:</strong> none intended. Do not put them outside sealed secret values.
          </li>
          <li>
            <strong>Duration:</strong> the agreement&rsquo;s term, then deletion as in section 9.
          </li>
          <li>
            <strong>Where:</strong> Amazon Web Services US East (N. Virginia), United States, and the
            sub-processors&rsquo; locations on the sub-processors page.
          </li>
          <li>
            <strong>Our contact:</strong> <F name="privacyEmail" />.
          </li>
        </ul>
      ),
    },
    {
      title: "Annex 2: security measures",
      body: (
        <ul className="legal-list">
          <li>
            <strong>Sealed values:</strong> secret values are sealed on the user&rsquo;s device to a per-environment key
            (hybrid post-quantum encryption), so our API stores and serves only ciphertext. The gateway opens a value in
            memory only for a request a grant allows, and never logs it or returns it to an agent.
          </li>
          <li>
            <strong>Keys:</strong> environment keys are wrapped by a key management service and signed, and the console
            checks the signature, so a server cannot slip in a key of its own.
          </li>
          <li>
            <strong>In transit:</strong> TLS on every connection, with post-quantum key exchange where the client
            supports it; HSTS on our websites.
          </li>
          <li>
            <strong>Separation:</strong> row-level security in the database keeps each workspace&rsquo;s rows apart;
            services run with least-privilege cloud roles; production runs in its own cloud account.
          </li>
          <li>
            <strong>Access:</strong> two-factor authentication, single sign-on and role-based access for customers; only
            the people who need it can reach production, with two-factor authentication and single sign-on.
          </li>
          <li>
            <strong>Audit:</strong> a tamper-evident audit log of every action by people and agents, hash-chained with
            signed checkpoints that customers can verify; holds and revocation stop agents at once.
          </li>
          <li>
            <strong>Logging:</strong> logs, traces and error reports are scrubbed of secret-shaped values and never hold
            request or response bodies.
          </li>
          <li>
            <strong>Development:</strong> code review on every change, secret scanning, dependency and licence checks,
            container image scanning, signed release attestations, and a public vulnerability disclosure policy.
          </li>
          <li>
            <strong>Resilience:</strong> managed database with automated backups kept <F name="backupRetention" />,
            alerts on the flows customers depend on, and the rule that unlocking, reading and exporting secrets never
            depend on billing or licensing.
          </li>
          <li>
            <strong>Deletion:</strong> deleted rows leave every read at once and are kept apart until purged (section
            9).
          </li>
        </ul>
      ),
    },
  ],
};
