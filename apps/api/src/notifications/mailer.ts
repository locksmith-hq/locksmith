import { SendMessageCommand, SQSClient } from "@aws-sdk/client-sqs";
import type { InlineImage } from "@locksmith/emails";
import { createTransport, type Transporter } from "nodemailer";

/** One rendered email. No secret value can be in it: it is written from an allow-listed payload. */
export interface OutboundMail {
  to: string;
  subject: string;
  html: string;
  text: string;
  /** The same key twice sends one email (the delivery row's id). */
  idempotencyKey: string;
  /** Images the HTML shows as `cid:` (the logo): sent inline with the email. */
  inline?: readonly InlineImage[] | undefined;
}

/** Fixed slugs only: provider text never reaches a row, a log or a response (N1 decision 7). */
export type MailErrorCode = "email.unreachable" | "email.rejected" | "email.no_recipient";

export class MailError extends Error {
  constructor(
    readonly code: MailErrorCode,
    /** True when trying again cannot help. */
    readonly final: boolean,
  ) {
    super(code);
    this.name = "MailError";
  }
}

/** How the API hands an email to whoever sends it. */
export interface Mailer {
  /** `smtp` or `queue`, for logs and tests. */
  readonly kind: string;
  send(mail: OutboundMail): Promise<void>;
}

/** Injection token for the configured mailer, or null when this deployment sends no email. */
export const MAILER = Symbol("MAILER");

export interface MailEnv {
  SMTP_HOST?: string | undefined;
  SMTP_PORT?: number | undefined;
  SMTP_FROM?: string | undefined;
  SMTP_SECURE?: "" | "0" | "1" | undefined;
  SMTP_USER?: string | undefined;
  SMTP_PASSWORD?: string | undefined;
  LOCKSMITH_MAIL_QUEUE_URL?: string | undefined;
  AWS_REGION?: string | undefined;
}

/**
 * SMTP through nodemailer: Mailpit locally, any relay in a self-hosted install. The password is operator
 * configuration like `DATABASE_URL`: never logged.
 */
export class SmtpMailer implements Mailer {
  readonly kind = "smtp";
  private readonly transport: Transporter;

  constructor(
    private readonly from: string,
    opts: { host: string; port: number; secure: boolean; user?: string | undefined; password?: string | undefined },
  ) {
    this.transport = createTransport({
      host: opts.host,
      port: opts.port,
      secure: opts.secure,
      // Plain SMTP is for a local sink only; anything with a password must use TLS.
      ignoreTLS: !opts.secure && !opts.user,
      ...(opts.user ? { auth: { user: opts.user, pass: opts.password ?? "" } } : {}),
      connectionTimeout: 5000,
      socketTimeout: 5000,
    });
  }

  async send(m: OutboundMail): Promise<void> {
    try {
      await this.transport.sendMail({
        from: this.from,
        to: m.to,
        subject: m.subject,
        html: m.html,
        text: m.text,
        messageId: `<${m.idempotencyKey}@locksmith>`,
        attachments: (m.inline ?? []).map((i) => ({
          filename: i.filename,
          content: i.content,
          encoding: "base64",
          contentType: i.contentType,
          cid: i.contentId,
          contentDisposition: "inline" as const,
        })),
      });
    } catch (err) {
      const code = (err as { responseCode?: number } | null)?.responseCode;
      throw typeof code === "number" && code >= 500
        ? new MailError("email.rejected", true)
        : new MailError("email.unreachable", false);
    }
  }
}

/**
 * Hands the email to an SQS queue; a mailer function outside the API's network sends it (in Locksmith Cloud,
 * through Resend). The API needs no mail provider key and no route to the internet beyond AWS's own endpoints,
 * which it reaches over IPv6 (dual-stack).
 */
export class QueueMailer implements Mailer {
  readonly kind = "queue";

  constructor(
    private readonly queueUrl: string,
    private readonly client: SQSClient,
  ) {}

  async send(m: OutboundMail): Promise<void> {
    try {
      await this.client.send(
        new SendMessageCommand({
          QueueUrl: this.queueUrl,
          MessageBody: JSON.stringify({
            v: 1,
            to: m.to,
            subject: m.subject,
            html: m.html,
            text: m.text,
            idempotency_key: m.idempotencyKey,
            inline: (m.inline ?? []).map((i) => ({
              filename: i.filename,
              content_type: i.contentType,
              content: i.content,
              content_id: i.contentId,
            })),
          }),
        }),
      );
    } catch {
      throw new MailError("email.unreachable", false);
    }
  }
}

/** The mailer this environment configures: SMTP, else the queue, else none (no email channel). */
export function mailerFromEnv(env: MailEnv, sqs?: SQSClient): Mailer | null {
  if (env.SMTP_HOST && env.SMTP_PORT && env.SMTP_FROM) {
    return new SmtpMailer(env.SMTP_FROM, {
      host: env.SMTP_HOST,
      port: env.SMTP_PORT,
      secure: env.SMTP_SECURE === "1",
      user: env.SMTP_USER,
      password: env.SMTP_PASSWORD,
    });
  }
  if (env.LOCKSMITH_MAIL_QUEUE_URL) {
    const region = env.AWS_REGION ?? /sqs\.([a-z0-9-]+)\./.exec(env.LOCKSMITH_MAIL_QUEUE_URL)?.[1];
    return new QueueMailer(
      env.LOCKSMITH_MAIL_QUEUE_URL,
      sqs ?? new SQSClient({ ...(region ? { region } : {}), useDualstackEndpoint: true, maxAttempts: 2 }),
    );
  }
  return null;
}
