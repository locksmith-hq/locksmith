import { Crumbs } from "./kit";
import { paid } from "./paid";
import { Locked, useLocked } from "./plans";

/**
 * One group's own page (`#/members/groups/<id>`): its people and their roles, what it reaches, archive and delete.
 * Groups are a Team feature and paid code, so the page comes from a paid build (`paid.pages["members/group"]`);
 * without it, or on a plan without the feature, it is locked under its trail.
 */
export function GroupPage({ id }: { id: string }) {
  const locked = useLocked("groups");
  const Page = paid.pages["members/group"];
  if (!locked && Page) return <Page id={id} />;
  return (
    <section>
      <Crumbs trail={[["User Management", "#/members"], ["Groups", "#/members/groups"], ["Group"]]} />
      <Locked feature="groups" />
    </section>
  );
}
