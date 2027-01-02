// The parts the sample pages share.
import { Dropdown, Option } from "../../../Dropdown";
import { Crumbs, Empty, Head } from "../../kit";
import { Button } from "@locksmith-hq/ui/button";

export function Sel({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: [string, string][];
}) {
  return (
    <Dropdown aria-label={label} value={value} onChange={(x) => onChange(x)}>
      {options.map(([val, text]) => (
        <Option key={val} value={val}>
          {text}
        </Option>
      ))}
    </Dropdown>
  );
}

export function NotFound({ what, list, href, name }: { what: string; list: string; href: string; name: string }) {
  return (
    <section className="kms-page">
      <Crumbs trail={[[list, href], [name]]} />
      <Head title={`No ${what} named ${name}`}>
        <Button asChild>
          <a href={href}>Back to {list.toLowerCase()}</a>
        </Button>
      </Head>
      <Empty icon="lock">Nothing here. Pick one from the {list.toLowerCase()} list.</Empty>
    </section>
  );
}
