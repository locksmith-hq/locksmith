import {
  SidebarGroup,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
} from "@locksmith-hq/ui/sidebar";

import { pageAt } from "../pages";
import { locate, type NavItem } from "../nav";
import { href } from "../site";
import { lowestPlan } from "./availability";

function Label({ route }: { route: string }) {
  const page = pageAt(route);
  if (!page) return <span>{route}</span>;
  const plan = lowestPlan(page);
  return (
    <>
      <span className="truncate">{page.nav}</span>
      {plan ? <span className="doc-side-badge">{plan}</span> : null}
      {page.status ? <span className="doc-side-badge">{page.status}</span> : null}
    </>
  );
}

const contains = (item: NavItem, route: string): boolean =>
  item.route === route || (item.children ?? []).some((c) => contains(c, route));

/** The open section's pages, grouped, with the open page marked. Sub-pages show when their parent is open. */
export function DocsSidebar({ route }: { route: string }) {
  const where = locate(route);
  if (!where) return null;
  return (
    <div className="doc-sidebar-inner">
      {where.section.groups.map((group) => (
        <SidebarGroup key={group.title} className="px-0">
          <SidebarGroupLabel>{group.title}</SidebarGroupLabel>
          <SidebarMenu>
            {group.items.map((item) => (
              <SidebarMenuItem key={item.route}>
                <SidebarMenuButton asChild isActive={item.route === route}>
                  <a href={href(item.route)} aria-current={item.route === route ? "page" : undefined}>
                    <Label route={item.route} />
                  </a>
                </SidebarMenuButton>
                {item.children && contains(item, route) ? (
                  <SidebarMenuSub>
                    {item.children.map((child) => (
                      <SidebarMenuSubItem key={child.route}>
                        <SidebarMenuSubButton
                          href={href(child.route)}
                          isActive={child.route === route}
                          aria-current={child.route === route ? "page" : undefined}
                        >
                          <Label route={child.route} />
                        </SidebarMenuSubButton>
                      </SidebarMenuSubItem>
                    ))}
                  </SidebarMenuSub>
                ) : null}
              </SidebarMenuItem>
            ))}
          </SidebarMenu>
        </SidebarGroup>
      ))}
    </div>
  );
}
