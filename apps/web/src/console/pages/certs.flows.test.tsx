// Certificates as a person works with them, on sample data: make an authority, issue from a request, download, revoke,
// turn an authority off.
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { pages } from "./certs";
import { usePki } from "./certs-data";

const Certificates = pages["certs/certificates"]!;
const Authorities = pages["certs/authorities"]!;
const sample = usePki.get();
const CSR = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBAA==\n-----END CERTIFICATE REQUEST-----";

let say: ReturnType<typeof vi.fn<(note: string) => void>>;
let user: ReturnType<typeof userEvent.setup>;
beforeEach(() => {
  say = vi.fn();
  user = userEvent.setup({ pointerEventsCheck: 0 });
});
afterEach(() => {
  usePki.set(sample);
  location.hash = "";
  vi.restoreAllMocks();
});

const click = (name: string | RegExp) => user.click(screen.getByRole("button", { name }));
const pick = async (label: string, option: string) => {
  await user.click(screen.getByRole("combobox", { name: label }));
  await user.click(await screen.findByRole("option", { name: option }));
};
const live = () => sample.certificates.find((c) => c.state === "active" && Date.parse(c.not_after) > Date.now())!;

/** What the page saved to the downloads folder, by file name. */
function downloads() {
  const saved: { name: string; text: Promise<string> }[] = [];
  let last: Blob;
  URL.createObjectURL = vi.fn((b: Blob) => ((last = b), "blob:x"));
  URL.revokeObjectURL = vi.fn();
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    saved.push({ name: this.download, text: last.text() });
  });
  return saved;
}

test("a root is made with the subject and limits asked for, and its page opens", async () => {
  render(<Authorities say={say} />);
  await click("New authority");
  await user.click(screen.getByRole("radio", { name: "Root" }));
  await user.type(screen.getByLabelText("Name"), " Lab Root ");
  await user.type(screen.getByLabelText("Organization"), "Acme Lab");
  await user.type(screen.getByLabelText("Country"), "il");
  await click("Next");
  await user.type(screen.getByLabelText(/^Valid for \(years\)/), "3");
  await user.type(screen.getByLabelText(/^Intermediates below it/), "1");
  await user.type(screen.getByLabelText(/^Revocation list address/), "https://pki.acme.example/lab.crl");
  await click("Next");
  await click("Make root");
  await waitFor(() => expect(say).toHaveBeenCalledWith("Lab Root is ready to sign"));
  const made = usePki.get().authorities.at(-1)!;
  expect(made).toMatchObject({
    name: "Lab Root",
    kind: "root",
    parent_id: null,
    path_len: 1,
    subject: "CN=Lab Root, O=Acme Lab, C=IL",
    crl_url: "https://pki.acme.example/lab.crl",
  });
  expect(location.hash).toBe(`#/app/certs/authorities/${made.id}`);
  expect(screen.queryByRole("dialog")).toBeNull();
});

test("an authority form with mistakes says what is wrong at each field and makes nothing", async () => {
  render(<Authorities say={say} />);
  await click("New authority");
  await user.type(screen.getByLabelText("Country"), "1");
  await click("Next");
  for (const problem of ["Give it a name", "Two letters, such as IL"])
    expect(screen.getByText(problem)).toBeInTheDocument();
  await user.type(screen.getByLabelText(/^Name/), "Lab");
  await user.clear(screen.getByLabelText(/^Country/));
  await click("Next");
  await user.type(screen.getByLabelText(/^Valid for \(years\)/), "40");
  await user.type(screen.getByLabelText(/^Intermediates below it/), "11");
  await click("Next");
  for (const problem of ["1 to 10 years", "0 to 10"]) expect(screen.getByText(problem)).toBeInTheDocument();
  expect(usePki.get().authorities).toHaveLength(sample.authorities.length);
});

test("a name already taken is refused, and the form stays open to change it", async () => {
  render(<Authorities say={say} />);
  await click("New authority");
  await user.type(screen.getByLabelText("Name"), "production tls");
  await click("Next");
  await click("Next");
  await click("Make intermediate");
  expect(await screen.findByText("An authority named production tls already exists")).toBeInTheDocument();
  await click("Back");
  await click("Back");
  await click("Cancel");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(say).not.toHaveBeenCalled();
});

test("a certificate is issued from a request, under the authority and for the use picked", async () => {
  render(<Certificates say={say} />);
  await click("Issue certificate");
  const dialog = screen.getByRole("dialog");
  await click("Next");
  expect(dialog.querySelector(".field-err")).not.toBeNull();
  await pick("Authority", "Service mesh");
  await user.click(screen.getByLabelText(/^Certificate request/));
  await user.paste(CSR);
  await click("Next");
  await user.type(screen.getByRole("textbox", { name: /^Names/ }), "api.mesh.acme.internal{Enter}");
  const days = screen.getByLabelText(/^Valid for \(days\)/);
  await user.clear(days);
  await user.type(days, "0");
  await click("Issue");
  expect(within(dialog).getByText(/^1 to \d+ days$/)).toBeInTheDocument();
  await user.clear(days);
  await user.type(days, "30");
  await click("Issue");
  await waitFor(() => expect(say).toHaveBeenCalledWith("Issued api.mesh.acme.internal"));
  const made = usePki.get().certificates.find((c) => c.common_name === "api.mesh.acme.internal")!;
  expect(made).toMatchObject({ ca_id: "ca_mesh", state: "active", names: { dns: ["api.mesh.acme.internal"] } });
  expect(Date.parse(made.not_after) - Date.parse(made.not_before)).toBe(30 * 86_400_000);
  expect(location.hash).toBe(`#/app/certs/certificates/${made.id}`);
});

test("searching and clearing the certificate list", async () => {
  const c = live();
  render(<Certificates say={say} />);
  const search = screen.getByRole("searchbox", { name: "Search certificates" });
  await user.type(search, c.serial);
  expect(screen.getAllByRole("row")).toHaveLength(2);
  await user.clear(search);
  await user.type(search, "no-such-name");
  expect(screen.getByText("No certificate matches")).toBeInTheDocument();
});

test("a certificate downloads alone or with the authorities above it", async () => {
  const c = live();
  const saved = downloads();
  render(<Certificates sub={c.id} say={say} />);
  await click("Download with chain");
  await click("Download");
  expect(await saved[0]!.text).toBe(c.chain_pem);
  expect(saved[0]!.name).toMatch(/\.chain\.pem$/);
  expect(await saved[1]!.text).toBe(c.certificate_pem);
});

test("a revoked certificate shows when and why, and cannot be revoked again", async () => {
  const c = live();
  render(<Certificates sub={c.id} say={say} />);
  await click("Revoke");
  await pick("Reason", "Its key was exposed");
  await click("Revoke certificate");
  await waitFor(() => expect(say).toHaveBeenCalledWith(expect.stringMatching(/ is revoked$/)));
  expect(usePki.get().certificates.find((x) => x.id === c.id)).toMatchObject({
    state: "revoked",
    revocation_reason: "key_compromise",
  });
  expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
  expect(screen.getByText(/, its key was exposed$/)).toBeInTheDocument();
});

test("turning an intermediate off revokes it, and it can sign nothing more", async () => {
  render(<Authorities sub="ca_mesh" say={say} />);
  expect(screen.getByRole("button", { name: "Issue certificate" })).toBeInTheDocument();
  await click("Turn off");
  await click("Turn off authority");
  await waitFor(() => expect(say).toHaveBeenCalledWith("Service mesh is turned off"));
  expect(usePki.get().authorities.find((a) => a.id === "ca_mesh")).toMatchObject({
    status: "disabled",
    revocation_reason: "cessation_of_operation",
  });
  expect(screen.queryByRole("button", { name: "Issue certificate" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Turn off" })).toBeNull();
});

test("a root is turned off without a reason, since nothing above it publishes a list", async () => {
  render(<Authorities sub="ca_root" say={say} />);
  await click("Turn off");
  expect(screen.queryByRole("combobox", { name: "Reason" })).toBeNull();
  await click("Turn off authority");
  await waitFor(() => expect(usePki.get().authorities.find((a) => a.id === "ca_root")!.status).toBe("disabled"));
  expect(usePki.get().authorities.find((a) => a.id === "ca_root")!.revoked_at ?? null).toBeNull();
});

test("a new intermediate starts under the authority it was asked from", async () => {
  render(<Authorities sub="ca_prod" say={say} />);
  await click("New intermediate");
  await user.type(screen.getByLabelText("Name"), "Payments TLS");
  await click("Next");
  await click("Next");
  await click("Make intermediate");
  await waitFor(() => expect(say).toHaveBeenCalledWith("Payments TLS is ready to sign"));
  expect(usePki.get().authorities.at(-1)).toMatchObject({ kind: "intermediate", parent_id: "ca_prod" });
});

test("an address that names nothing says so, and a failed read says why on every page", () => {
  const { unmount } = render(<Certificates sub="crt_gone" say={say} />);
  expect(screen.getByText("No such certificate")).toBeInTheDocument();
  unmount();
  usePki.set({ state: "error", error: "HTTP 503", authorities: [], certificates: [] });
  for (const [Page, sub] of [
    [pages["certs/overview"]!, undefined],
    [Certificates, undefined],
    [Certificates, "crt_1"],
    [Authorities, undefined],
    [Authorities, "ca_1"],
  ] as const) {
    const page = render(<Page {...(sub ? { sub } : {})} say={say} />);
    expect(page.container.textContent).toContain("HTTP 503");
    page.unmount();
  }
});
