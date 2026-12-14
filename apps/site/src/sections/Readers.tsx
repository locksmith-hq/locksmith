import { Pill } from "@locksmith-hq/ui/pill";
import { READERS } from "../content";

// The security model as large type: one row for each party that could read a stored value, the answer beside
// its name and how beside that. Under it, the three layers of protection as one band, from before a leak to after.
export function Readers() {
  return (
    <section id="security" aria-labelledby="security-h">
      <div className="wrap">
        <div className="head">
          <h2 id="security-h">{READERS.title}</h2>
        </div>
        <ul className="readers" aria-label="Who can read a stored secret value">
          {READERS.rows.map((r) => (
            <li key={r.who} data-can={r.can}>
              <p className="readers-who">
                <strong>{r.who}</strong>{" "}
                {/* "No" is the reassuring answer, so it carries the calm tone; "Yes" is the exposure to weigh. */}
                <Pill tone={r.can ? "warning" : "live"}>{r.can ? "Yes" : "No"}</Pill>
              </p>
              <p className="readers-how">{r.text}</p>
            </li>
          ))}
        </ul>
        {/* Defense in depth as one band read left to right: before a leak, if a token leaks, after. */}
        <ol className="depth" aria-label="Defense in depth">
          {READERS.labels.map((x) => (
            <li key={x.name}>
              <span className="depth-band">
                <span className="depth-when">{x.when}</span>
                <strong>{x.name}</strong>
              </span>
              <span className="depth-text">{x.text}</span>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}
