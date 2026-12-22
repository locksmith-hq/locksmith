// Where the product review and `--explore` run (E2E_ON, `scripts/e2e-dev.sh --on <where>`). The saved setups and the
// checks are written once: they take what differs between the places from here and never ask which one it is.
//   cloud    the local stack, run as Locksmith Cloud runs: many workspaces, shared gateways (the default)
//   onprem   a self-hosted install on this machine: the bundle a customer runs (infra/docker/compose.yaml)
//   dev      the deployed dev environment, which is a cloud install (never production)
import { DEV, SELFHOST } from ".";

export type Target = {
  name: "cloud" | "onprem" | "dev";
  /** What kind of install it is, for a check that is about one kind. */
  install: "cloud" | "onprem";
  console: string;
  api: string;
  /** The install's own gateway. None: the fixtures start gateways for the run. */
  gateway?: string;
  /** Whether the API's own MCP server (the hub) is served there. */
  hub: boolean;
  /**
   * One owner and one workspace for every run, because nobody can make users there at will. A run then goes one test at
   * a time, skips the checks tagged `@new-user`, and deletes what it made.
   */
  shared: boolean;
  /** How the install's gateway reaches the fake outside services of this process. None: it can't. */
  mocks?: { bind: string; host: string };
};

/** The deployed environment's addresses come from outside: this repository is public and names no private one. */
function deployed(): Target {
  const url = (name: string) => {
    const u = new URL(process.env[name] || fail(`${name} is not set: the address of the dev environment`));
    if (u.protocol !== "https:" || !u.hostname.split(".").includes("dev"))
      fail(`${name}=${u.origin}: only a dev environment (https, with a "dev" label in its name), never production`);
    return u.origin;
  };
  const console = url("E2E_DEV_URL");
  return {
    name: "dev",
    install: "cloud",
    console,
    api: console,
    gateway: url("E2E_DEV_GATEWAY_URL"),
    hub: false,
    shared: true,
  };
}

function fail(why: string): never {
  throw new Error(why);
}

function target(): Target {
  const on = process.env.E2E_ON || "cloud";
  if (on === "dev") return deployed();
  if (on === "onprem")
    return {
      name: "onprem",
      install: "onprem",
      console: SELFHOST.url,
      api: SELFHOST.url,
      gateway: process.env.SELFHOST_GATEWAY_URL ?? "http://localhost:8081",
      hub: false,
      shared: true,
      // The bundle runs in containers, which see this machine under Docker's name for it (scripts/e2e-elsewhere.sh,
      // which also names the one address of it that only they reach).
      mocks: { bind: process.env.E2E_MOCK_BIND ?? "127.0.0.1", host: "host.docker.internal" },
    };
  if (on !== "cloud") fail(`E2E_ON=${on}: expected cloud, onprem or dev`);
  return {
    name: "cloud",
    install: "cloud",
    console: DEV.console,
    api: DEV.api,
    hub: true,
    shared: false,
    mocks: { bind: "127.0.0.1", host: "127.0.0.1" },
  };
}

export const TARGET = target();
