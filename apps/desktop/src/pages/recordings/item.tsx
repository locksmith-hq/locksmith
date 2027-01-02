// One recording in the list.
import { useEffect, useMemo, useRef, useState } from "react";
import { remembered } from "../../lib/bridge";
import { ALL, Failed, HANDED, isOf, sameFile, sameRuns, see, type Handed, useRecordings, wrong } from "./list";
import { conversationsOf } from "./recordings-conversations";
import { AgentIcon, calledOf } from "./recordings-table";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@locksmith-hq/ui/breadcrumb";
import { projectOf, readsFrom } from "./recordings-search";
import { Cut } from "./cut";
import { home } from "./recordings-moments";
import { Times } from "./times";
import { Overloaded } from "./late";
import { Detail, WIDE } from "./opened";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Button } from "@locksmith-hq/ui/button";
import { Loader } from "@locksmith-hq/ui/loader";

/** The page of one recording. Other pages link to it as `recordings/<id>`. */
export function Item({ item, go }: { item: string; go: (page: string) => void }) {
  const [handed] = useState(() => {
    const it = remembered().get(HANDED) as Handed | undefined;
    remembered().delete(HANDED);
    return it && isOf(it.recording, item) ? it : undefined;
  });
  const { data, error, fresh, current, more, loading, failed, loadMore } = useRecordings(ALL);
  const last = useRef(handed?.recording);
  const behind = useRef(false);
  const open = useMemo(() => {
    const all = conversationsOf(data ?? []);
    const had = last.current;
    const now = all.find((r) => isOf(r, item)) ?? (had && (all.find((r) => sameFile(r, had)) ?? had));
    // News of another recording draws nothing here again.
    return had && !behind.current && now?.key === had.key && sameRuns(now, had) ? had : now;
  }, [data, item]);
  if (last.current !== open) behind.current = false;
  last.current = open;
  // It may be on an older page of the list, so those are read until it is there.
  const look = !open && fresh && current && !loading && !failed;
  useEffect(() => {
    if (look && more) void loadMore();
  }, [look, more, loadMore]);
  const mark = open && wrong(open);
  useEffect(() => {
    if (mark) void see(mark);
  }, [mark]);
  const name = open ? calledOf(open) : "Recording";
  return (
    // The conversation scrolls, and what is above it stays.
    <div data-fill className="flex min-h-0 flex-1 flex-col">
      <div className={WIDE}>
        <Breadcrumb className="mb-3 text-sm">
          <BreadcrumbList>
            <BreadcrumbItem>
              <BreadcrumbLink asChild>
                <button type="button" onClick={() => go("recordings")}>
                  Recordings
                </button>
              </BreadcrumbLink>
            </BreadcrumbItem>
            <BreadcrumbSeparator />
            <BreadcrumbItem className="min-w-0">
              <BreadcrumbPage dir={readsFrom(name)} className="line-clamp-1 text-left font-sans wrap-anywhere">
                {name}
              </BreadcrumbPage>
            </BreadcrumbItem>
          </BreadcrumbList>
        </Breadcrumb>
        {open && (
          <>
            <header className="mb-5 flex flex-wrap items-start gap-x-8 gap-y-4">
              <div className="flex min-w-80 flex-1 items-start gap-3.5">
                <AgentIcon agent={open.agent} size={38} />
                <div className="min-w-0 flex-1">
                  <h1 className="m-0 text-2xl leading-8 font-bold tracking-tight">
                    <Cut dir={readsFrom(name)}>{name}</Cut>
                  </h1>
                  <p className="m-0 truncate text-sm text-muted-foreground">
                    {projectOf(open) && `${home(open.folder)} on `}
                    {open.computer}
                  </p>
                </div>
              </div>
              <Times r={open} />
            </header>
            {/* Only this computer's own recorder says that one is open. */}
            {open.open && !open.ended && <Overloaded />}
          </>
        )}
      </div>
      {open ? (
        <Detail key={open.key} behind={behind} recording={open} looking={handed?.looking} go={go} />
      ) : failed ? (
        <EmptyState
          kind="error"
          title="That recording could not be loaded"
          action={
            <Button type="button" variant="outline" onClick={() => void loadMore()}>
              Try again
            </Button>
          }
        >
          {failed}
        </EmptyState>
      ) : error ? (
        <Failed error={error} />
      ) : look && !more ? (
        <EmptyState
          title="That recording is no longer on this computer"
          action={
            <Button type="button" variant="outline" onClick={() => go("recordings")}>
              Back to recordings
            </Button>
          }
        >
          This computer keeps recordings for a month.
        </EmptyState>
      ) : (
        <Loader />
      )}
    </div>
  );
}
