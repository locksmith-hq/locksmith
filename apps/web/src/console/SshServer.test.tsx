// @vitest-environment jsdom
// Adding an SSH server with an API: what is sent, that the private key only ever goes to the sealer, and what the user
// reads when something is refused. The key code itself is tested in packages/seal.
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";

const MADE = { file: "canary-private-made", publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMade" };
const OWN = { file: "canary-private-own", publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOwn" };
const HOST_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHost";

const fake = vi.hoisted(() => ({
  addWithBinding: vi.fn(),
  newSshKey: vi.fn(),
  readSshKey: vi.fn(),
}));
vi.mock("./live", async (load) => ({
  ...(await load<typeof import("./live")>()),
  isLive: () => true,
  send: async (call: (r: typeof fake) => unknown) => call(fake),
  loadSealer: async () => fake,
}));
const { AddSshServer } = await import("./SshServer");
const { useBindings } = await import("./pages/bindings-data");

const onAdded = vi.fn();
beforeEach(() => {
  vi.clearAllMocks();
  useBindings.set([]);
  fake.newSshKey.mockResolvedValue(MADE);
  fake.readSshKey.mockImplementation(async (text: string) => {
    if (text === "locked") throw new Error("the private key has a passphrase");
    return OWN;
  });
  fake.addWithBinding.mockImplementation(async (_p, _e, _n, _f, b) => ({
    id: "sec_new",
    waits: false,
    binding: { id: "gwb_1", ...b },
  }));
  render(<AddSshServer project="shop" env="dev" taken={["DB_1"]} onAdded={onAdded} onClose={() => undefined} />);
});
afterEach(cleanup);

const user = userEvent.setup();
const next = () => user.click(screen.getByRole("button", { name: "Next" }));
const box = (name: RegExp) => screen.getByRole("textbox", { name });

test("the name's example is a server, not an API key", () => {
  expect(box(/^Name/).getAttribute("placeholder")).toBe("Web server 1");
});

async function toLoginKey() {
  await user.type(box(/^Name/), "web 1");
  await user.type(box(/^Host/), "web-1.example.com");
  await user.type(box(/^User/), "deploy");
  await next();
  await user.click(box(/server's public key/));
  await user.paste(`web-1.example.com ${HOST_KEY}\n`);
  await next();
}

test("a server is saved with a key made here, and its public half is shown to put on the server", async () => {
  await toLoginKey();
  expect(screen.getByText(`${MADE.publicKey} locksmith`)).toBeTruthy();
  expect(document.body.textContent).not.toContain("canary-private");
  await user.click(screen.getByRole("button", { name: "Add server" }));
  await waitFor(() => expect(onAdded).toHaveBeenCalledWith("WEB_1", "sec_new", false));
  expect(fake.addWithBinding).toHaveBeenCalledWith("shop", "dev", "WEB_1", MADE.file, {
    kind: "ssh",
    name: "web-1",
    spec: {
      host: "web-1.example.com",
      port: 22,
      user: "deploy",
      host_key: HOST_KEY,
      public_key: MADE.publicKey,
    },
  });
});

test("nothing goes on until the server and its key are right", async () => {
  await user.type(box(/^Name/), "db 1");
  await user.type(box(/^Host/), "root@db");
  await next();
  expect(screen.getByText(/A host name or IPv4 address only/)).toBeTruthy();
  expect(screen.getByText(/A user name on the server/)).toBeTruthy();
  expect(screen.getByRole("button", { name: "Next" })).toBeTruthy();
  expect(fake.addWithBinding).not.toHaveBeenCalled();
});

test("an existing key is read here, and one with a passphrase says what to do", async () => {
  await toLoginKey();
  await user.click(screen.getByRole("radio", { name: "Existing key" }));
  await user.click(box(/^Private key/));
  await user.paste("locked");
  expect(await screen.findByText(/This key has a passphrase/)).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Add server" }));
  expect(fake.addWithBinding).not.toHaveBeenCalled();

  await user.clear(box(/^Private key/));
  await user.click(box(/^Private key/));
  await user.paste("a good key");
  expect(await screen.findByText(`${OWN.publicKey} locksmith`)).toBeTruthy();
  fake.addWithBinding.mockRejectedValueOnce(new Error("changes are paused"));
  await user.click(screen.getByRole("button", { name: "Add server" }));
  expect(await screen.findByText("WEB_1 was not added: changes are paused")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Add server" }));
  await waitFor(() => expect(onAdded).toHaveBeenCalledTimes(1));
  expect(fake.addWithBinding.mock.lastCall![3]).toBe(OWN.file);
});
