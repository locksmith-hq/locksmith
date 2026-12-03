import { CreateQueueCommand, ReceiveMessageCommand, SQSClient } from "@aws-sdk/client-sqs";
import { GenericContainer, Wait, type StartedTestContainer } from "testcontainers";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { renderNotificationEmail } from "./email.js";
import { MailError, mailerFromEnv, QueueMailer, SmtpMailer } from "./mailer.js";

// The two mail transports against real stand-ins: Mailpit for SMTP, Floci for SQS (never real AWS).
let mailpit: StartedTestContainer;
let floci: StartedTestContainer;

beforeAll(async () => {
  [mailpit, floci] = await Promise.all([
    new GenericContainer("axllent/mailpit:v1.34.0")
      .withExposedPorts(1025, 8025)
      .withWaitStrategy(Wait.forHttp("/readyz", 8025))
      .start(),
    new GenericContainer("floci/floci:2.5.0").withExposedPorts(4566).withWaitStrategy(Wait.forListeningPorts()).start(),
  ]);
}, 180_000);

afterAll(async () => {
  await mailpit?.stop();
  await floci?.stop();
});

const mail = async () => ({
  ...(await renderNotificationEmail(
    {
      kind: "agents.paused",
      actor: { type: "user", id: "u1", name: "dana@acme.test" },
      object_name: null,
      count: null,
      occurred_at: "2026-12-03T10:00:00.000Z",
      link: "/access/agents",
    },
    { workspace: "Acme", consoleUrl: "https://console.example.test" },
  )),
  to: "owner@acme.test",
  idempotencyKey: "0193a2b0-0000-7000-8000-000000000001",
});

describe("mailer from the environment", () => {
  it("prefers SMTP, then the queue, else none", () => {
    expect(mailerFromEnv({})).toBeNull();
    expect(mailerFromEnv({ SMTP_HOST: "localhost", SMTP_PORT: 1025, SMTP_FROM: "a@b.test" })?.kind).toBe("smtp");
    expect(mailerFromEnv({ LOCKSMITH_MAIL_QUEUE_URL: "https://sqs.us-east-1.amazonaws.com/1/mail" })?.kind).toBe(
      "queue",
    );
  });
});

describe("SMTP", () => {
  it("delivers html and text to Mailpit", async () => {
    const m = new SmtpMailer("Locksmith <alerts@locksmith.test>", {
      host: mailpit.getHost(),
      port: mailpit.getMappedPort(1025),
      secure: false,
    });
    await m.send(await mail());
    const base = `http://${mailpit.getHost()}:${mailpit.getMappedPort(8025)}`;
    const list = (await (await fetch(`${base}/api/v1/messages`)).json()) as {
      messages: { ID: string; Subject: string }[];
    };
    expect(list.messages[0]!.Subject).toBe("Action needed: All agents are paused");
    const msg = (await (await fetch(`${base}/api/v1/message/${list.messages[0]!.ID}`)).json()) as {
      HTML: string;
      Text: string;
      Inline: { ContentID: string; ContentType: string }[];
    };
    expect(msg.HTML).toContain("Open in Locksmith");
    expect(msg.HTML).toContain("cid:locksmith-logo-light");
    // The logo travels with the email, light and dark.
    expect(msg.Inline.map((i) => i.ContentID).sort()).toEqual(["locksmith-logo-dark", "locksmith-logo-light"]);
    expect(msg.Text).toContain("https://console.example.test/#/access/agents");
  });

  it("an unreachable relay is a retryable, fixed slug", async () => {
    const m = new SmtpMailer("a@b.test", { host: "127.0.0.1", port: 1, secure: false });
    await expect(m.send(await mail())).rejects.toEqual(new MailError("email.unreachable", false));
  });
});

describe("queue", () => {
  it("puts one message with the rendered email on the queue", async () => {
    const sqs = new SQSClient({
      region: "us-east-1",
      endpoint: `http://${floci.getHost()}:${floci.getMappedPort(4566)}`,
      credentials: { accessKeyId: "test", secretAccessKey: "test" },
    });
    const { QueueUrl } = await sqs.send(new CreateQueueCommand({ QueueName: "mail" }));
    await new QueueMailer(QueueUrl!, sqs).send(await mail());
    const got = await sqs.send(new ReceiveMessageCommand({ QueueUrl, WaitTimeSeconds: 2 }));
    const body = JSON.parse(got.Messages![0]!.Body!);
    expect(body).toMatchObject({ v: 1, to: "owner@acme.test", subject: "Action needed: All agents are paused" });
    expect(body.idempotency_key).toBe("0193a2b0-0000-7000-8000-000000000001");
    expect(body.html).toContain("All agents are paused");
    expect(body.inline.map((i: { content_id: string }) => i.content_id)).toEqual([
      "locksmith-logo-light",
      "locksmith-logo-dark",
    ]);
  });

  it("a queue that cannot be reached is a retryable, fixed slug", async () => {
    const sqs = new SQSClient({
      region: "us-east-1",
      endpoint: "http://127.0.0.1:1",
      credentials: { accessKeyId: "test", secretAccessKey: "test" },
      maxAttempts: 1,
    });
    await expect(new QueueMailer("http://127.0.0.1:1/1/mail", sqs).send(await mail())).rejects.toEqual(
      new MailError("email.unreachable", false),
    );
  });
});
