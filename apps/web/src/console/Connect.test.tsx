import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { Connect, readRequest } from "./Connect";

const client = (n: string) =>
  `lsc_${btoa(JSON.stringify({ n, r: ["http://localhost/callback"] }))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "")}`;
const query = (o: Record<string, string>) => `?${new URLSearchParams(o).toString()}`;
const good = {
  response_type: "code",
  client_id: client("Claude Code"),
  redirect_uri: "http://localhost:53682/callback",
  code_challenge: "A".repeat(43),
  code_challenge_method: "S256",
  state: "st",
};

test("reads the request: the app's name and where the person goes back", () => {
  const r = readRequest(query(good));
  expect(r).toMatchObject({ clientName: "Claude Code", returnsTo: "this computer", state: "st" });
  expect(readRequest(query({ ...good, redirect_uri: "https://claude.ai/api/mcp/auth_callback" }))).toMatchObject({
    returnsTo: "claude.ai",
  });
  expect(readRequest(query({ ...good, code_challenge_method: "plain" }))).toHaveProperty("error");
  expect(readRequest(query({ ...good, client_id: "someone" }))).toHaveProperty("error");
  expect(readRequest(query({ ...good, response_type: "token" }))).toHaveProperty("error");
});

test("Allow approves in the chosen workspace and goes back to the app", async () => {
  const approve = vi.fn(async () => ({ redirect_to: "http://localhost:53682/callback?code=c&state=st", granted: 2 }));
  const navigate = vi.fn();
  const orgs = [
    { id: "p", name: "Tomer" },
    { id: "o", name: "Acme" },
  ];
  render(
    <Connect request={readRequest(query(good))} orgs={orgs} initialOrg="o" approve={approve} navigate={navigate} />,
  );
  expect(screen.getByRole("heading", { name: "Connect Claude Code" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Allow" }));
  await waitFor(() => expect(navigate).toHaveBeenCalledWith("http://localhost:53682/callback?code=c&state=st"));
  expect(approve).toHaveBeenCalledWith("o", expect.objectContaining({ clientId: good.client_id }));
});

test("Cancel connects nothing; a bad request shows why", () => {
  const approve = vi.fn();
  const { unmount } = render(
    <Connect request={readRequest(query(good))} orgs={[{ id: "p", name: "T" }]} approve={approve} />,
  );
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(screen.getByText(/Nothing was connected/)).toBeTruthy();
  expect(approve).not.toHaveBeenCalled();
  unmount();
  render(<Connect request={readRequest("?")} orgs={[]} approve={approve} />);
  expect(screen.getByText("This connection cannot continue")).toBeTruthy();
});

test("a person whose agents are blocked is told why nothing connects", async () => {
  const approve = vi.fn(async () => {
    throw Object.assign(new Error("blocked"), { status: 403 });
  });
  const navigate = vi.fn();
  render(
    <Connect
      request={readRequest(query(good))}
      orgs={[{ id: "o", name: "Acme" }]}
      approve={approve}
      navigate={navigate}
    />,
  );
  fireEvent.click(screen.getByRole("button", { name: "Allow" }));
  await waitFor(() => expect(screen.getByText(/An owner or admin of Acme blocked your agents/)).toBeTruthy());
  expect(navigate).not.toHaveBeenCalled();
});
