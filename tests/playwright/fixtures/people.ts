// Users of a workspace, each signed in as themselves without a browser: a test about who may do what needs an owner, an
// admin and a few members at once, and clicking through a sign-in page for each would be most of its time. The sign-in
// is the console's own (the issuer's page with PKCE, then `/v1/auth/sign-in`), so every token is a real user's.
//
//   const team = await Team.create(4);                      // an owner, an admin and two members, in a new workspace
//   await team.member.call("GET", "/v1/projects");          // as the first member
//   await Workspace.ensure(team.owner, team.org, "a", "b"); // a user is a Caller: the workspace helpers take one
//
// On a self-hosted install (E2E_ON=onprem) users sign up on its own sign-in service and join by an invite, as there:
// it has one workspace, so every team is that workspace's owner with users of its own.
import { request, type APIRequestContext, type APIResponse, type Page } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";
import { closeSync, existsSync, openSync, readFileSync, writeFileSync } from "node:fs";
import { DEV, SELFHOST } from "../stacks";
import { TARGET } from "../stacks/target";
import { signInHere } from "./console";
import { createUser } from "./keycloak";
import { mailedCode } from "./mail";
import { PASSWORD as SELFHOST_PASSWORD, signInHere as signInSelfhost } from "./selfhost";
import { subject, type Agent, type Caller, type Secret } from "./workspace";

const selfhost = TARGET.install === "onprem";
const PASSWORD = selfhost ? SELFHOST_PASSWORD : "people-dev-only";
const REDIRECT = `${TARGET.console}/`;
const issuer = `${selfhost ? SELFHOST.issuer : DEV.issuer}/protocol/openid-connect`;
/** The owner of the self-hosted install, whom the product review makes too (ui/review/review.ts). */
const SELFHOST_OWNER = "owner@example.test";

/** An address in a page of the sign-in service: from its settings, or from the plain form. */
const link = (html: string, name: string, plain?: RegExp) =>
  (new RegExp(`"${name}":\\s*"([^"]+)"`).exec(html)?.[1] ?? plain?.exec(html)?.[1])
    ?.replaceAll("\\/", "/")
    .replaceAll("&amp;", "&");

type Follow = (browser: APIRequestContext, url: string) => Promise<string>;

/** One of an answer's refusals, short enough to print. */
export const outcome = async (r: APIResponse) => {
  const body = (await r.json().catch(() => ({}))) as { type?: string; detail?: string; title?: string };
  return `${r.status()}${r.ok() ? "" : ` ${(body.type ?? "").split("/").at(-1)} ${body.detail ?? body.title ?? ""}`}`;
};

export class Person implements Caller {
  /** Their public id (`usr_…`). */
  id = "";
  /** The workspace `call` acts in: their own until a team sets it. */
  org = "";
  private access = "";
  private refresh = "";
  private expires = 0;
  private constructor(
    readonly email: string,
    private readonly http: APIRequestContext,
  ) {}

  /** A new verified user, signed in. On a self-hosted install, one who has signed up and is in nothing until invited. */
  static async create(label: string): Promise<Person> {
    const email = `${label}-${Date.now().toString(36)}-${randomBytes(3).toString("hex")}@locksmith.test`;
    if (selfhost) return Person.signUp(email, label);
    await createUser(email, PASSWORD, label);
    return Person.signIn(email);
  }

  private static async signUp(email: string, label: string) {
    const p = new Person(email, await request.newContext({ baseURL: TARGET.api }));
    await p.authenticate(label);
    return p;
  }

  /** The owner of the self-hosted install: made by its setup link the first time, signed in after that. */
  static async selfhostOwner(): Promise<Person> {
    const file = `${process.env.E2E_ONPREM_DIR}/setup-link`;
    const first = () => {
      try {
        closeSync(openSync(`${file}.claimed`, "wx")); // one worker uses the link, the others wait for it
        return true;
      } catch {
        return false;
      }
    };
    if (existsSync(`${file}.used`) || !first()) {
      for (const end = Date.now() + 30_000; !existsSync(`${file}.used`) && Date.now() < end;)
        await new Promise((ok) => setTimeout(ok, 250));
      return Person.signIn(SELFHOST_OWNER);
    }
    const p = await Person.signUp(SELFHOST_OWNER, "Owner");
    const r = await p.send(undefined, "POST", "/v1/setup", {
      token: readFileSync(file, "utf8").trim().split("/").at(-1),
    });
    if (!r.ok()) throw new Error(`setup link: ${await outcome(r)}`);
    writeFileSync(`${file}.used`, "");
    await p.arrive();
    return p;
  }

  /** A new sign-in of someone who exists: another session of the same user. */
  static async signIn(email: string): Promise<Person> {
    const p = new Person(email, await request.newContext({ baseURL: TARGET.api }));
    await p.authenticate();
    await p.arrive();
    return p;
  }

  /**
   * Signs in another way than with a password: `hints` go to the sign-in service, and `follow` takes the browser from
   * there to the console's address with the code. `joined`: whether the workspace is expected to let them in.
   */
  static async through(email: string, hints: Record<string, string>, follow: Follow, joined = true): Promise<Person> {
    const p = new Person(email, await request.newContext({ baseURL: TARGET.api }));
    await p.authenticate(undefined, { hints, follow });
    if (joined) await p.arrive();
    return p;
  }

  /** Records the sign-in with the API, as the console does, and learns who they are and where they work. */
  private async arrive() {
    const r = await this.send(undefined, "POST", "/v1/auth/sign-in", {});
    if (!r.ok()) throw new Error(`sign-in of ${this.email}: ${await outcome(r)}`);
    const me = await this.send(undefined, "GET", "/v1/me");
    if (!me.ok()) throw new Error(`/v1/me as ${this.email}: ${await outcome(me)}`);
    this.id = ((await me.json()) as { user_id: string }).user_id;
    const orgs = await this.send(undefined, "GET", "/v1/orgs");
    const body = (await orgs.json()) as { items: { id: string }[] };
    this.org = body.items?.[0]?.id ?? "";
  }

  /** The issuer's page, with their password; with `lastName`, its sign-up page first. */
  private async authenticate(lastName?: string, via?: { hints: Record<string, string>; follow: Follow }) {
    const verifier = randomBytes(32).toString("base64url");
    const browser = await request.newContext();
    const start = `${issuer}/auth?${new URLSearchParams({
      client_id: "locksmith-web",
      redirect_uri: REDIRECT,
      response_type: "code",
      scope: "openid email profile",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
      ...via?.hints,
    })}`;
    if (via) {
      const code = new URL(await via.follow(browser, start)).searchParams.get("code");
      if (!code) throw new Error(`the issuer did not sign ${this.email} in`);
      return this.tokens({ grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: REDIRECT });
    }
    const page = await browser.get(start);
    let html = await page.text();
    if (lastName) {
      const signUp = link(html, "registrationUrl");
      if (!signUp) throw new Error("the issuer has no sign-up page");
      html = await (await browser.get(new URL(signUp, issuer).href)).text();
    }
    const action = link(html, lastName ? "registrationAction" : "loginAction", /action="([^"]+)"/);
    if (!action) throw new Error(`the issuer showed no sign-in form (${page.status()})`);
    const done = await browser.post(new URL(action, issuer).href, {
      form: lastName
        ? { email: this.email, firstName: "Test", lastName, password: PASSWORD, "password-confirm": PASSWORD }
        : { username: this.email, password: PASSWORD },
      maxRedirects: 0,
    });
    const code = new URL(done.headers().location ?? "", REDIRECT).searchParams.get("code");
    if (!code) throw new Error(`the issuer did not sign ${this.email} in (${done.status()})`);
    await browser.dispose();
    await this.tokens({ grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: REDIRECT });
  }

  private async tokens(form: Record<string, string>) {
    const r = await this.http.post(`${issuer}/token`, { form: { client_id: "locksmith-web", ...form } });
    if (!r.ok()) throw new Error(`token of ${this.email}: ${r.status()}`);
    const t = (await r.json()) as { access_token: string; refresh_token: string; expires_in: number };
    [this.access, this.refresh, this.expires] = [t.access_token, t.refresh_token, Date.now() + t.expires_in * 1000];
  }

  /** Any call of the API, in the workspace `org` (none: the user's own affairs). */
  async send(org: string | undefined, method: string, path: string, data?: unknown): Promise<APIResponse> {
    if (this.refresh && Date.now() > this.expires - 30_000)
      await this.tokens({ grant_type: "refresh_token", refresh_token: this.refresh });
    return this.http.fetch(path, {
      method,
      data,
      headers: { authorization: `Bearer ${this.access}`, ...(org ? { "x-locksmith-org": org } : {}) },
    });
  }

  call(method: string, path: string, data?: unknown) {
    return this.send(this.org, method, path, data);
  }

  /** A call that has to work: its body. */
  async ok<T = Record<string, never>>(method: string, path: string, data?: unknown): Promise<T> {
    const r = await this.call(method, path, data);
    if (!r.ok()) throw new Error(`${method} ${path} as ${this.email.split("-")[0]}: ${await outcome(r)}`);
    const text = await r.text();
    return (text ? JSON.parse(text) : {}) as T;
  }

  /** Enters the emailed code that a sensitive change asks for. It holds for ten minutes of this sign-in. */
  async stepUp() {
    if (selfhost) return; // it sends no email, so it asks for no code
    const after = Date.now() - 1000;
    await this.ok("POST", "/v1/me/sign-in-code/step-up");
    await this.ok("POST", "/v1/me/sign-in-code/verify", { code: await mailedCode(this.email, after) });
  }

  /** Invites `person` with `role`, and they accept. Any access (`groups`, `projects`) goes in `access`. */
  async invite(person: Person, role: "owner" | "admin" | "member", access: object = {}) {
    const { token } = await this.ok<{ token: string }>("POST", "/v1/orgs/current/invites", {
      email: person.email,
      role,
      ...access,
    });
    const r = await person.send(undefined, "POST", "/v1/invites/accept", { token });
    if (!r.ok()) throw new Error(`accept as ${person.email}: ${await outcome(r)}`);
    if (!person.id) await person.arrive(); // a self-hosted install lets nobody in before their invite
    person.org = this.org;
  }

  /**
   * Connects an agent of theirs, as an MCP client does (register, allow, one-time code). With no `secrets` it follows
   * what they may use; with some, it has those only.
   */
  async connect(secrets?: Secret[], client = "e2e agent"): Promise<Agent> {
    const redirect_uri = "http://127.0.0.1:7777/callback";
    const { client_id } = await this.ok<{ client_id: string }>("POST", "/v1/oauth/register", {
      client_name: client,
      redirect_uris: [redirect_uri],
      token_endpoint_auth_method: "none",
    });
    const code_verifier = randomBytes(32).toString("base64url");
    const { redirect_to, agent } = await this.ok<{ redirect_to: string; agent: { id: string; name: string } }>(
      "POST",
      "/v1/oauth/authorize",
      {
        client_id,
        redirect_uri,
        code_challenge: createHash("sha256").update(code_verifier).digest("base64url"),
        code_challenge_method: "S256",
        ...(secrets ? { secret_ids: secrets.map((s) => s.id) } : {}),
      },
    );
    const code = new URL(redirect_to).searchParams.get("code") ?? "";
    const r = await this.http.post("/v1/oauth/token", {
      form: { grant_type: "authorization_code", code, code_verifier, redirect_uri, client_id },
    });
    if (!r.ok()) throw new Error(`agent token of ${this.email}: ${await outcome(r)}`);
    const { access_token: token } = (await r.json()) as { access_token: string };
    return { ...agent, uuid: subject(token), token, grants: {} };
  }

  /** Signs them in on `page` and opens the workspace they work in, not their own. */
  async browse(page: Page) {
    await page.addInitScript(([key, org]) => localStorage.setItem(key!, org!), ["locksmith.org", this.org]);
    await page.goto("/");
    if (selfhost) await signInSelfhost(page, this.email);
    else await signInHere(page, { email: this.email, password: PASSWORD });
  }

  dispose = () => this.http.dispose();
}

/** A workspace with users of every built-in role. */
export class Team {
  private constructor(
    readonly org: string,
    readonly owner: Person,
    readonly admin: Person,
    readonly members: Person[],
  ) {}

  /** A new workspace with an owner, an admin and `members` members, on `plan` where the build has plans. */
  static async create(members = 2, plan?: string): Promise<Team> {
    const [admin, ...rest] = (await Promise.all(
      ["admin", ...Array.from({ length: members }, (_, i) => `member${i + 1}`)].map(Person.create),
    )) as [Person, ...Person[]];
    const owner = selfhost ? await Person.selfhostOwner() : await Person.create("owner");
    if (selfhost) {
      const team = await Team.gather(owner, admin, rest);
      if (plan) await team.plan(plan);
      return team;
    }
    const r = await owner.send(undefined, "POST", "/v1/orgs", { name: `team-${randomBytes(4).toString("hex")}` });
    if (!r.ok()) throw new Error(`new workspace: ${await outcome(r)}`);
    owner.org = ((await r.json()) as { id: string }).id;
    const team = new Team(owner.org, owner, admin, rest);
    if (plan) await team.plan(plan, members + 10);
    return Team.gather(owner, admin, rest);
  }

  private static async gather(owner: Person, admin: Person, members: Person[]) {
    await owner.stepUp();
    await owner.invite(admin, "admin");
    for (const m of members) await owner.invite(m, "member");
    return new Team(owner.org, owner, admin, members);
  }

  /** The first member. */
  get member(): Person {
    return this.members[0]!;
  }

  get everyone(): Person[] {
    return [this.owner, this.admin, ...this.members];
  }

  /**
   * Puts the workspace on a plan, as an operator does. Only a build of the API that has the operator's routes serves
   * them (E2E_OPERATOR_TOKEN is its token); answers whether this one does.
   */
  async plan(plan: string, seats = 25): Promise<boolean> {
    if (selfhost) {
      // The plan of its licence, which a new install takes up within half a minute of its setup.
      for (const end = Date.now() + 60_000; Date.now() < end; await new Promise((ok) => setTimeout(ok, 1000)))
        if ((await this.owner.ok<{ source: string }>("GET", "/v1/entitlements")).source === "assigned") return true;
      return false;
    }
    const token = process.env.E2E_OPERATOR_TOKEN;
    if (!token) return false;
    const r = await fetch(`${TARGET.api}/internal/v1/plan`, {
      method: "PUT",
      headers: {
        authorization: `Bearer ${token}`,
        "x-locksmith-org": this.org,
        "content-type": "application/json",
      },
      body: JSON.stringify({ plan, seats }),
    });
    if (!r.ok) throw new Error(`plan ${plan}: ${r.status} ${await r.text()}`);
    return true;
  }

  dispose = () => Promise.all(this.everyone.map((p) => p.dispose()));
}
