// #/workspace/<workspace>/<page>: a page of the workspace the link names, whichever one this browser had open last. The
// desktop app's links are like this, so that "Upgrade" never lands on another workspace's bill.
import { useEffect } from "react";
import { Building2 } from "lucide-react";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { isLive, openWorkspace, rememberOrg } from "./live";

export function WorkspaceLink({ org, page }: { org: string; page: string[] }) {
  const place = isLive() ? openWorkspace(org) : "open";
  const to = `#/${page.join("/")}`;
  useEffect(() => {
    if (place === "other") openWorkspace(org, true);
    if (place !== "open") return;
    // Remembered, so that a reload (coming back from a payment page) stays on this workspace.
    if (isLive()) rememberOrg(org);
    location.replace(to);
  }, [org, place, to]);
  if (place !== "none") return <Spinner aria-label="Opening the workspace" />;
  return (
    <EmptyState icon={<Building2 />} title="This link is for another workspace">
      Sign in as a user of that workspace to open it.
    </EmptyState>
  );
}
