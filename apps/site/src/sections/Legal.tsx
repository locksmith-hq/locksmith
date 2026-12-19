import { Link } from "@locksmith-hq/ui/link";
import { DRAFT, F } from "../legal/facts";
import { LEGAL_DOCS, legalDoc } from "../legal/docs";
import { sectionNumber } from "../legal/types";
import { path } from "../path";

// One legal page (terms, privacy, DPA, sub-processors, acceptable use): its title, the date it took effect, its
// sections in one readable column, and the other legal pages after it. The page shown follows the address.
export function Legal() {
  const doc = legalDoc(path());
  return (
    <section id={doc.id} aria-labelledby={`${doc.id}-h`}>
      <div className="wrap">
        <div className="head">
          <h1 id={`${doc.id}-h`}>{doc.title}</h1>
          <p className="legal-date">
            Effective <F name="effectiveDate" />
          </p>
          {DRAFT ? (
            <p className="legal-draft" role="note">
              Draft: this page is not in effect yet. Details in [CAPITALS] are still to be filled in.
            </p>
          ) : null}
        </div>
        <div className="legal">
          {doc.sections.map((s, i) => (
            <section key={i} aria-label={s.title}>
              <h2>
                {sectionNumber(doc, i) ? `${sectionNumber(doc, i)}. ` : ""}
                {s.title}
              </h2>
              {s.body}
            </section>
          ))}
          <nav aria-label="Legal" className="legal-more">
            <h2>Legal</h2>
            <ul className="legal-list">
              {LEGAL_DOCS.map((d) => (
                <li key={d.id}>
                  {d.id === doc.id ? (
                    <span aria-current="page">{d.title}</span>
                  ) : (
                    <Link href={`/${d.id}/`}>{d.title}</Link>
                  )}
                </li>
              ))}
              <li>
                <Link href="https://github.com/locksmith-hq/locksmith/blob/main/SECURITY.md">Security policy</Link>
              </li>
            </ul>
          </nav>
        </div>
      </div>
    </section>
  );
}
