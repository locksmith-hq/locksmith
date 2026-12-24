import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { pages } from "./bindings";
import { useBindings } from "./bindings-data";
import { useSecrets } from "./gateway-data";

const Page = Object.values(pages)[0]!;
type User = ReturnType<typeof userEvent.setup>;

const open = () => {
  const say = vi.fn();
  render(<Page say={say} />);
  return { say, user: userEvent.setup({ pointerEventsCheck: 0 }) };
};
const store = () => useBindings.get();
const domain = (label: string) => screen.getByRole("button", { name: new RegExp(`^${label.replace(/\./g, "\\.")}`) });
/** Opens Add a binding and picks a secret, by typing part of its name or place. */
async function addFor(user: User, search: string) {
  await user.click(screen.getByRole("button", { name: "Add a binding" }));
  const form = await screen.findByRole("form", { name: "Add a binding" });
  await user.type(within(form).getByPlaceholderText("Search secrets"), search);
  await user.click(within(form).getAllByRole("option")[0]!);
  return form;
}
/** Goes on through every step that is left. */
const toEnd = async (user: User, form: HTMLElement) => {
  for (let next; (next = within(form).queryByRole("button", { name: "Next" }));) await user.click(next);
};
const replace = async (user: User, field: HTMLElement, text: string) => {
  await user.clear(field);
  await user.type(field, text);
};

test("a binding for a known secret is filled in from its service", async () => {
  const { user, say } = open();
  const form = await addFor(user, "OPENAI_API_KEY");
  expect(form.textContent).toContain("Filled in from");
  expect(within(form).getByLabelText("Address")).toHaveValue("api.openai.com");
  await toEnd(user, form);
  await user.click(within(form).getByRole("button", { name: "Add binding" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith(expect.stringMatching(/can now send .*OPENAI_API_KEY.* to/)));
});

test("a missing secret is marked, the form stays on its step and nothing is saved", async () => {
  const { user } = open();
  const before = store().length;
  await user.click(screen.getByRole("button", { name: "Add a binding" }));
  const form = await screen.findByRole("form", { name: "Add a binding" });
  await user.click(within(form).getByRole("button", { name: "Next" }));
  expect(within(form).getByRole("alert")).toHaveTextContent(/secret/i);
  expect(within(form).queryByRole("button", { name: "Add binding" })).toBeNull();
  await user.click(within(form).getByRole("button", { name: "Cancel" }));
  expect(store()).toHaveLength(before);
});

test("each way to sign in shows the request the upstream gets, never a value", async () => {
  const { user } = open();
  const form = await addFor(user, "POSTHOG");
  await user.click(within(form).getByRole("button", { name: "Next" }));
  await replace(user, within(form).getByLabelText("Address"), "api.example.com");
  await user.click(within(form).getByRole("button", { name: "Next" }));
  /** The request as the last step shows it; then back to the sign-in. */
  const request = async () => {
    await user.click(within(form).getByRole("button", { name: "Next" }));
    const { textContent } = within(form).getByRole("region", { name: "What happens" });
    await user.click(within(form).getByRole("button", { name: "Back" }));
    return textContent;
  };

  await user.click(within(form).getByRole("radio", { name: /API key header|Header/ }));
  await replace(user, within(form).getByLabelText("Header name"), "X-API-Key");
  expect(await request()).toContain("X-API-Key: ‹POSTHOG_API_KEY›");

  await user.click(within(form).getByRole("radio", { name: /Basic|Username/ }));
  await replace(user, within(form).getByLabelText("Username"), "bot");
  expect(await request()).toContain("Authorization: Basic base64(bot:‹POSTHOG_API_KEY›)");
  await user.click(within(form).getByRole("radio", { name: "In the key (user:password)" }));
  expect(await request()).toContain("‹user part of POSTHOG_API_KEY›:‹password part of POSTHOG_API_KEY›");
  await user.click(within(form).getByRole("radio", { name: "From a secret" }));
  expect(form.textContent).toContain("Agents need a grant on this secret too.");

  await user.click(within(form).getByRole("radio", { name: /Query|URL/ }));
  await replace(user, within(form).getByLabelText("Parameter name"), "api_key");
  expect(await request()).toContain("GET https://api.example.com/…?api_key=‹POSTHOG_API_KEY›");

  await user.click(within(form).getByRole("radio", { name: /OAuth/ }));
  await replace(user, within(form).getByLabelText("Token URL"), "https://auth.example.com/token");
  await replace(user, within(form).getByLabelText("Client id"), "abc");
  await user.type(within(form).getByLabelText("Scope"), "read");
  expect(await request()).toContain("The gateway gets a token from auth.example.com");

  await user.click(within(form).getByRole("radio", { name: /Custom/ }));
  await replace(user, within(form).getByLabelText("Header"), "X-Auth");
  await user.clear(within(form).getByLabelText("Value"));
  await user.paste("Key {secret}");
  expect(await request()).toContain("X-Auth: Key ");
});

test("a Git binding says what agents may do, pushing included only when chosen", async () => {
  const { user } = open();
  const form = await addFor(user, "POSTHOG");
  await user.click(within(form).getByRole("button", { name: "Next" }));
  await user.click(within(form).getByRole("radio", { name: /^Git/ }));
  await replace(user, within(form).getByLabelText("Host"), "git.example.com");
  await replace(user, within(form).getByLabelText("Repositories"), "acme/web");
  expect(form.textContent).toContain("Pushing is refused.");
  await user.click(within(form).getByRole("radio", { name: "Also push" }));
  expect(form.textContent).toContain("Agents can clone and fetch git.example.com/acme/web, and push to it.");
  await toEnd(user, form);
  await user.click(within(form).getByRole("button", { name: "Add binding" }));
  await waitFor(() =>
    expect(store().find((b) => b.kind === "git" && JSON.stringify(b.spec).includes("git.example.com"))).toBeTruthy(),
  );
});

test("an AWS binding hands out credentials only when that is turned on", async () => {
  const { user } = open();
  const form = await addFor(user, "TAX_API_KEY");
  await user.click(within(form).getByRole("button", { name: "Next" }));
  await user.click(within(form).getByRole("radio", { name: /^AWS/ }));
  await replace(user, within(form).getByLabelText(/Role/), "arn:aws:iam::123456789012:role/agents");
  await replace(user, within(form).getByLabelText("Region"), "eu-west-1");
  expect(form.textContent).toContain("No AWS credential reaches the agent.");
  await user.click(within(form).getByRole("switch", { name: /Hand credentials/ }));
  expect(form.textContent).toContain("Agents get credentials that expire within the hour.");
});

test("a cloud role signs in to a cloud only, and the gateway needs no key for it", async () => {
  const before = useSecrets.get();
  useSecrets.set((ss) => [{ ...ss[0]!, id: "sec_role", name: "AWS_DEPLOY", version: 0, cloudRole: true }, ...ss]);
  const { user } = open();
  const form = await addFor(user, "AWS_DEPLOY");
  await user.click(within(form).getByRole("button", { name: "Next" }));
  expect(within(form).queryByRole("radio", { name: /^Git/ })).toBeNull();
  expect(form.textContent).toContain("it only signs in to a cloud.");
  const test = within(form).getByRole("button", { name: "Test role" });
  expect(test).toHaveProperty("disabled", true);
  await replace(user, within(form).getByLabelText(/^Role ARN/), "arn:aws:iam::123456789012:role/agents");
  await user.click(within(form).getByRole("button", { name: "Test role" }));
  await waitFor(() => expect(within(form).getByRole("status").textContent).toContain("AWS account 123456789012"));
  // An answer is about one role: another ARN clears it.
  await user.type(within(form).getByLabelText(/^Role ARN/), "2");
  expect(within(form).getByRole("status").textContent).toBe("");
  await toEnd(user, form);
  expect(form.textContent).toContain("with its own identity. No access key is stored.");
  await user.click(within(form).getByRole("button", { name: "Add binding" }));
  await waitFor(() =>
    expect(store().find((b) => b.spec["secret_id"] === "sec_role")?.spec).toMatchObject({ sign_in: "role" }),
  );
  useSecrets.set(() => before);
});

test("a cloud role signs in to Google Cloud through a provider, once that answers", async () => {
  const before = useSecrets.get();
  useSecrets.set((ss) => [{ ...ss[0]!, id: "sec_gcp", name: "GCP_REPORTS", version: 0, cloudRole: true }, ...ss]);
  const { user } = open();
  const form = await addFor(user, "GCP_REPORTS");
  await user.click(within(form).getByRole("button", { name: "Next" }));
  // Its name says which cloud; the other can still be picked.
  expect(
    within(form)
      .getByRole("radio", { name: /^Google Cloud/ })
      .getAttribute("aria-checked"),
  ).toBe("true");
  expect(within(form).getByRole("radio", { name: /^AWS/ })).toBeTruthy();
  const provider = "projects/123/locations/global/workloadIdentityPools/locksmith/providers/gateway";
  await replace(user, within(form).getByLabelText(/^Provider/), "projects/acme");
  await user.click(within(form).getByRole("button", { name: "Next" }));
  expect(form.textContent).toContain("with the project's number");
  await replace(user, within(form).getByLabelText(/^Provider/), `//iam.googleapis.com/${provider}`);
  await replace(user, within(form).getByLabelText("Service account"), "reports@acme.iam.gserviceaccount.com");
  await user.click(within(form).getByRole("button", { name: "Test access" }));
  await waitFor(() => expect(within(form).getByRole("status").textContent).toContain("Google Cloud project 123"));
  await user.click(within(form).getByRole("switch", { name: /Hand credentials/ }));
  await toEnd(user, form);
  expect(form.textContent).toContain("It can do everything the service account can");
  await user.click(within(form).getByRole("button", { name: "Add binding" }));
  await waitFor(() =>
    expect(store().find((b) => b.kind === "gcp")?.spec).toEqual({
      secret_id: "sec_gcp",
      provider,
      service_account: "reports@acme.iam.gserviceaccount.com",
      vend: true,
    }),
  );
  expect((await screen.findAllByText("Google Cloud project 123")).length).toBeGreaterThan(0);
  useSecrets.set(() => before);
});

test("a domain's panel edits a binding and removes it after asking", async () => {
  const { user, say } = open();
  await user.click(domain("acme.atlassian.net"));
  const panel = await screen.findByRole("dialog");
  expect(panel.textContent).toContain("JIRA_API_TOKEN + JIRA_USER");
  await user.click(within(panel).getByRole("button", { name: /Actions/ }));
  await user.click(await screen.findByRole("menuitem", { name: "Edit" }));
  const form = await screen.findByRole("form", { name: "Edit jira" });
  await toEnd(user, form);
  await replace(user, within(form).getByLabelText("Name"), "jira-cloud");
  await user.click(within(form).getByRole("button", { name: "Save changes" }));
  await waitFor(() => expect(say).toHaveBeenCalledWith("Saved jira-cloud"));

  const again = await screen.findByRole("dialog");
  await user.click(within(again).getByRole("button", { name: /Actions/ }));
  await user.click(await screen.findByRole("menuitem", { name: "Remove from this domain" }));
  const ask = await screen.findByRole("alertdialog");
  expect(ask.textContent).toContain("stops sending it to acme.atlassian.net");
  await user.click(within(ask).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(screen.queryByText("acme.atlassian.net")).toBeNull());
});

test("a secret added to a domain keeps the domain's address, and one already bound is not offered", async () => {
  const { user } = open();
  await user.click(domain("api.stripe.com"));
  await user.click(await screen.findByRole("button", { name: "Add a secret" }));
  const form = await screen.findByRole("form", { name: "Add a secret to api.stripe.com" });
  expect(within(form).queryByRole("option", { name: /STRIPE_SECRET_KEY.*production/ })).toBeNull();
  await user.type(within(form).getByPlaceholderText("Search secrets"), "DATABASE_URL");
  await user.click(within(form).getAllByRole("option")[0]!);
  expect(within(form).queryByLabelText("Address")).toBeNull();
  await toEnd(user, form);
  await user.click(within(form).getByRole("button", { name: "Add secret" }));
  await waitFor(() =>
    expect(store().filter((b) => JSON.stringify(b.spec).includes("https://api.stripe.com")).length).toBe(4),
  );
});

test("the search finds a domain by its secret, and says when nothing matches", async () => {
  const { user } = open();
  await user.type(screen.getByRole("searchbox", { name: "Search bindings" }), "OPENAI");
  expect(domain("api.openai.com")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /^api\.stripe\.com/ })).toBeNull();
  await user.type(screen.getByRole("searchbox", { name: "Search bindings" }), "zzz");
  expect(screen.getByText(/No binding matches/)).toBeInTheDocument();
});
