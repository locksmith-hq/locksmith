// A real OpenSSH server on this machine, and an agent's `smith` that logs in to it. The server is one a workspace would
// save: it lets in one key, whose private half the test hands to the workspace and then forgets.
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { freePort } from "./gateways";
import { DEV, SMITH_BIN } from "../stacks";

const SSHD = "/usr/sbin/sshd";
/** OpenSSH's server and `smith`, on Linux (the runners' `ssh` package has the server). */
export const canRunSshd = process.platform === "linux" && existsSync(SSHD) && existsSync(SMITH_BIN);

export type SshServer = {
  host: string;
  port: number;
  /** The user every login is for: the one who runs the tests. */
  user: string;
  hostKey: string;
  publicKey: string;
  /** The private key that logs in, once: the caller saves it as a secret and never prints it. */
  takeKey: () => string;
  close: () => void;
};

export async function startSshd(): Promise<SshServer> {
  const dir = mkdtempSync(join(tmpdir(), "e2e-sshd-"));
  const at = (name: string) => join(dir, name);
  const key = (name: string) => {
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", at(name)]);
    return readFileSync(at(`${name}.pub`), "utf8").trim();
  };
  const hostKey = key("host");
  const publicKey = key("login");
  writeFileSync(at("allowed"), `${publicKey}\n`, { mode: 0o600 });
  const port = await freePort();
  writeFileSync(
    at("config"),
    `Port ${port}
ListenAddress 127.0.0.1
HostKey ${at("host")}
AuthorizedKeysFile ${at("allowed")}
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
PermitRootLogin prohibit-password
PidFile none
Subsystem sftp internal-sftp
`,
  );
  // Run as root, it wants the folder its service would have made.
  if (userInfo().uid === 0) mkdirSync("/run/sshd", { recursive: true });
  const child: ChildProcess = spawn(SSHD, ["-D", "-e", "-f", at("config")], {
    stdio: ["ignore", "ignore", openSync(at("log"), "w")],
  });
  const close = () => {
    child.kill();
    rmSync(dir, { recursive: true, force: true });
  };
  for (const end = Date.now() + 10_000; !(await answers(port));) {
    if (Date.now() < end && child.exitCode === null) {
      await new Promise((ok) => setTimeout(ok, 50));
      continue;
    }
    const log = readFileSync(at("log"), "utf8");
    close();
    throw new Error(`sshd did not start: ${log}`);
  }
  const takeKey = () => {
    const file = readFileSync(at("login"), "utf8");
    rmSync(at("login"));
    return file;
  };
  return { host: "127.0.0.1", port, user: userInfo().username, hostKey, publicKey, takeKey, close };
}

const answers = (port: number) =>
  new Promise<boolean>((ok) => {
    const s = connect(port, "127.0.0.1");
    s.once("connect", () => (s.destroy(), ok(true)));
    s.once("error", () => ok(false));
  });

type Ran = { code: number | null; out: string; err: string };
export type Smith = { run: (...args: string[]) => Ran; close: () => void };

/** The `smith` command, signed in as the agent of `token` on the gateway at `gateway`, in a home of its own. */
export function smithAs(token: string, gateway: string): Smith {
  const home = mkdtempSync(join(tmpdir(), "e2e-smith-"));
  const { exp } = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString()) as { exp: number };
  const signedIn = {
    access_token: token,
    expires_at_unix: exp,
    control_plane_url: DEV.api,
    gateway_url: gateway,
  };
  writeFileSync(join(home, "agent.json"), JSON.stringify(signedIn), { mode: 0o600 });
  return {
    run: (...args) => {
      const r = spawnSync(SMITH_BIN, args, {
        env: { PATH: process.env.PATH, HOME: home, LOCKSMITH_HOME: home },
        encoding: "utf8",
        timeout: 30_000,
      });
      return { code: r.status, out: r.stdout, err: r.stderr };
    },
    close: () => rmSync(home, { recursive: true, force: true }),
  };
}
