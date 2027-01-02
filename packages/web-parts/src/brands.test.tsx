import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import { GitHubMark, GoogleG } from "./brands";

test("the marks keep their brand's colours and are hidden from screen readers, as the button names the way", () => {
  const google = renderToStaticMarkup(<GoogleG />);
  for (const colour of ["#EA4335", "#4285F4", "#FBBC05", "#34A853"]) expect(google).toContain(colour);
  expect(renderToStaticMarkup(<GitHubMark />)).toContain('fill="currentColor"');
  for (const mark of [google, renderToStaticMarkup(<GitHubMark />)]) expect(mark).toContain('aria-hidden="true"');
});
