// What can be done with findings, from the list and from the page of one: move, open and remove, each with its window.
import { useState } from "react";
import { FolderInput, SquareArrowOutUpRight, Trash2, type LucideIcon } from "lucide-react";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import type { RowAction } from "@locksmith-hq/ui/row-actions";
import { messageOf } from "../../lib/bridge";
import { kindOf, linesText, list } from "./kind";
import { MoveKey } from "./MoveKey";
import { openFile, removeKeys, scan, type Finding } from "./store";

/** In the menu of a finding's row, and as buttons on its page. */
export interface Action extends RowAction {
  icon: LucideIcon;
  /** The one to do first. */
  main?: boolean;
}

const linesOf = ({ lines, removes }: Finding) => {
  const [first = 0, ...more] = lines;
  if (more.length) return linesText(lines);
  return removes && removes > 1 ? `lines ${first} to ${first + removes - 1}` : `line ${first}`;
};

// The page may be scrolled when a message appears above it.
export const intoView = (e: HTMLElement | null) => e?.scrollIntoView?.({ block: "center" });

export function useActions() {
  const [moving, setMoving] = useState<Finding>();
  const [removing, setRemoving] = useState<Finding[]>([]);
  /** `id`: the finding it is about, when it is about one. */
  const [failed, setFailed] = useState<{ id?: number; why: string }>();
  const open = async ({ id }: Finding) => {
    setFailed(undefined);
    try {
      await openFile(id);
    } catch (e) {
      await scan(false);
      setFailed({ id, why: messageOf(e) });
    }
  };
  const remove = async () => {
    setFailed(undefined);
    try {
      const kept = await removeKeys(removing.map((f) => f.id));
      if (kept.length) setFailed({ why: kept.map((k) => (k.file ? `${k.file}: ${k.why}` : k.why)).join("\n") });
    } catch (e) {
      setFailed({ why: messageOf(e) });
    }
  };
  const actionsOf = (f: Finding): Action[] => [
    ...(f.change ? [{ label: "Move to workspace", main: true, icon: FolderInput, run: () => setMoving(f) }] : []),
    { label: "Open file", icon: SquareArrowOutUpRight, run: () => void open(f) },
    ...(f.removes !== null
      ? [{ label: "Remove from file", icon: Trash2, danger: true, run: () => setRemoving([f]) }]
      : []),
  ];
  const files = [...new Set(removing.map((f) => f.file))];
  const one = removing.length === 1 ? removing[0] : undefined;
  const dialogs = (
    <>
      <ConfirmDialog
        open={removing.length > 0}
        onClose={() => setRemoving([])}
        onConfirm={remove}
        title={
          one
            ? `Remove the key from ${one.file}?`
            : `Remove ${removing.length} keys from ${files.length} ${files.length === 1 ? "file" : "files"}?`
        }
        confirmLabel={one ? "Remove key" : `Remove ${removing.length} keys`}
        danger
      >
        {one ? (
          <>
            {kindOf(one.rule)}, {linesOf(one)}. It is deleted for good and Locksmith keeps no copy, so save it first if
            you still need it. The rest of the file stays as it is. Programs that read the key from this file stop
            working.
          </>
        ) : (
          <>
            They are deleted for good and Locksmith keeps no copy, so save the ones you still need first. The rest of
            each file stays as it is. Programs that read the keys from these files stop working.
            <span className="mt-3 block max-h-40 overflow-y-auto font-mono text-xs wrap-anywhere">
              {files.map((file) => (
                <span key={file} className="block py-0.5">
                  {file}, {list.format(new Set(removing.filter((f) => f.file === file).map(linesOf)))}
                </span>
              ))}
            </span>
          </>
        )}
      </ConfirmDialog>
      {moving?.change && <MoveKey finding={moving} change={moving.change} onClose={() => setMoving(undefined)} />}
    </>
  );
  return { actionsOf, open: (f: Finding) => void open(f), remove: setRemoving, failed, setFailed, dialogs };
}
