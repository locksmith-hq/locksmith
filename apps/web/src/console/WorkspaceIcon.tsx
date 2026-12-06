// A workspace's icon: its uploaded image (the company logo, say), else the first letter of its name.
import { initials } from "@locksmith-hq/ui/avatar-upload";
import type { Workspace } from "./data";

export const WorkspaceIcon = ({ w }: { w: Pick<Workspace, "name" | "icon"> }) => (
  <span className="av grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]">
    {w.icon ? <img src={w.icon} alt="" /> : w.name[0]}
  </span>
);

/**
 * A project's tile in the switchers (a user is always the kit's round PictureAvatar): their uploaded picture, else their initials.
 * `scope` is the outlined look of the project switcher.
 */
export const PictureTile = ({ src, name, scope }: { src?: string; name: string; scope?: boolean }) => (
  <span
    className={`av${scope ? " scope" : ""} grid size-10 place-items-center rounded-[11px] bg-muted text-[15px] font-bold text-muted-foreground [&_svg]:size-[18px]`}
  >
    {src ? <img src={src} alt="" /> : initials(name)}
  </span>
);
