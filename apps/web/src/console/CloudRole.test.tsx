// @vitest-environment jsdom
// Testing the AWS role behind a cloud role, with an API: what is sent, and what a refusal says.
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";

const fake = vi.hoisted(() => ({
  testAwsRole: vi.fn(async (..._: string[]) => "123456789012"),
  testGcpAccess: vi.fn(async (..._: string[]) => "123"),
}));
vi.mock("./live", async (load) => ({
  ...(await load<typeof import("./live")>()),
  isLive: () => true,
  send: async (call: (r: typeof fake) => unknown) => call(fake),
}));
const { TestCloudRole, TestGcpAccess } = await import("./CloudRole");

afterEach(cleanup);

const ARN = "arn:aws:iam::123456789012:role/agents";

test("a refused role says what to check, and a second try clears it", async () => {
  fake.testAwsRole.mockRejectedValueOnce(new Error("AWS refused the role: check its ARN"));
  render(<TestCloudRole s={{ project: "acme", env: "dev", id: "se_1" }} roleArn={ARN} region="eu-west-1" ready />);
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Test role" }));
  await waitFor(() => expect(screen.getByRole("status").textContent).toBe("AWS refused the role: check its ARN"));
  await user.click(screen.getByRole("button", { name: "Test role" }));
  await waitFor(() =>
    expect(screen.getByRole("status").textContent).toBe("The gateway signed in to AWS account 123456789012."),
  );
  expect(fake.testAwsRole).toHaveBeenLastCalledWith("acme", "dev", "se_1", ARN, "eu-west-1");
});

test("Google Cloud access is tried with the provider and account typed", async () => {
  render(<TestGcpAccess s={{ project: "acme", env: "dev", id: "se_1" }} provider="projects/123/x" account="" ready />);
  await userEvent.setup().click(screen.getByRole("button", { name: "Test access" }));
  await waitFor(() =>
    expect(screen.getByRole("status").textContent).toBe("The gateway signed in to Google Cloud project 123."),
  );
  expect(fake.testGcpAccess).toHaveBeenLastCalledWith("acme", "dev", "se_1", "projects/123/x", "");
});
