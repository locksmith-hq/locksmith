import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@locksmith-hq/ui/breadcrumb";

/** The way back from the page of one finding. */
export const Crumbs = ({ go, children }: { go: (page: string) => void; children: string }) => (
  <Breadcrumb className="mb-2 text-sm">
    <BreadcrumbList>
      <BreadcrumbItem>
        <BreadcrumbLink asChild>
          <button type="button" onClick={() => go("findings")}>
            Findings
          </button>
        </BreadcrumbLink>
      </BreadcrumbItem>
      <BreadcrumbSeparator />
      <BreadcrumbItem>
        <BreadcrumbPage className="wrap-anywhere">{children}</BreadcrumbPage>
      </BreadcrumbItem>
    </BreadcrumbList>
  </Breadcrumb>
);
