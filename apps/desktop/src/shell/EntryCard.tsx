import type { ReactNode } from "react";
import { Card } from "@locksmith-hq/ui/card";
import { Mark } from "@locksmith-hq/ui/mark";

/** The whole window before a workspace is open: the console's sign-in card. */
export function EntryCard({ title, children }: { title: ReactNode; children: ReactNode }) {
  return (
    <main className="grid h-svh place-items-center overflow-y-auto bg-[radial-gradient(60%_50%_at_50%_0%,color-mix(in_oklab,var(--brand)_14%,transparent),transparent_70%)] p-6">
      <Card className="w-full max-w-[380px] items-center gap-3.5 rounded-[18px] px-7 pt-9 pb-6 text-center shadow-md">
        <Mark size={72} />
        <h1 className="mt-1 text-xl font-semibold">{title}</h1>
        {children}
      </Card>
    </main>
  );
}
