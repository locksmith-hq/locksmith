import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";

/** Which workspace an app connects to. Nothing for someone with one workspace: there is no choice to make. */
export function WorkspacePicker({
  orgs,
  value,
  onChange,
}: {
  orgs: readonly { id: string; name: string }[];
  value: string;
  onChange: (id: string) => void;
}) {
  if (orgs.length < 2) return null;
  return (
    <label className="flex flex-col gap-1.5 text-sm font-medium">
      Workspace
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger aria-label="Workspace" className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {orgs.map((o) => (
            <SelectItem key={o.id} value={o.id}>
              {o.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </label>
  );
}
