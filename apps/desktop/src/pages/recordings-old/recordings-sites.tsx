// "6 sites reached", which says which ones when the user points at it or comes to it with the keyboard.
import { Globe } from "lucide-react";
import { plain } from "./recordings-model";
import { plural } from "./recordings-moments";
import { Tip } from "./recordings-tip";

/** `names`: the sites that are known, the one reached most often first. `total`: how many there are. */
export function Sites({ names, total = names.length }: { names: string[]; total?: number }) {
  const label = `${plural(total, "site")} reached`;
  const icon = "size-3.5 flex-none";
  if (!names.length)
    return (
      <span className="inline-flex items-center gap-1.5">
        <Globe className={icon} aria-hidden="true" />
        {label}
      </span>
    );
  const left = total - names.length;
  return (
    <Tip
      lines={names.map((name) => ({ key: name, body: plain(name) }))}
      more={left > 0 && `and ${left.toLocaleString("en-US")} more`}
      className="-mx-1.5 -my-0.5 gap-1.5 text-inherit transition-colors duration-200 hover:text-foreground focus-visible:text-foreground data-[state=delayed-open]:text-foreground data-[state=instant-open]:text-foreground"
    >
      <Globe
        className={`${icon} transition-[transform,color] duration-500 ease-out group-hover:rotate-y-360 group-hover:text-(--brand-text) group-focus-visible:rotate-y-360 group-focus-visible:text-(--brand-text) motion-reduce:transition-none`}
        aria-hidden="true"
      />
      {/* A dotted line says that there is more, and a solid one is drawn over it. */}
      <span className="relative underline decoration-(--input) decoration-dotted underline-offset-4 transition-colors group-hover:decoration-transparent group-focus-visible:decoration-transparent after:absolute after:inset-x-0 after:-bottom-0.5 after:h-px after:origin-left after:scale-x-0 after:bg-(--brand-text) after:transition-transform after:duration-300 after:ease-out group-hover:after:scale-x-100 group-focus-visible:after:scale-x-100 motion-reduce:after:transition-none">
        {label}
      </span>
    </Tip>
  );
}
