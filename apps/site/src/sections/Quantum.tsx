import { ArrowUpRight } from "lucide-react";
import { QUANTUM } from "../content";

// Post-quantum: the words and why now on the left; on the right, every protection as a row with its pair of
// algorithms, the post-quantum one first and the classical one beside it, joined by a plus.
export function Quantum() {
  return (
    <section id="quantum" className="ground-surface" aria-labelledby="quantum-h">
      <div className="wrap cols">
        <div className="side pq-side">
          <div className="head">
            <h2 id="quantum-h">{QUANTUM.title}</h2>
            <p>{QUANTUM.lead}</p>
          </div>
          <div className="pq-why">
            <p className="pq-why-name">
              <strong>{QUANTUM.why.name}</strong> <span>{QUANTUM.why.date}</span>
            </p>
            <ul>
              {QUANTUM.why.items.map((x) => (
                <li key={x.href}>
                  <p>{x.text}</p>
                  <a href={x.href} target="_blank" rel="noreferrer">
                    {x.link}
                    <ArrowUpRight aria-hidden="true" />
                    <span className="sr-only"> (opens in a new tab)</span>
                  </a>
                </li>
              ))}
            </ul>
          </div>
        </div>
        <div className="main panel pq-board" data-ui>
          <p className="pq-hybrid">{QUANTUM.hybrid}</p>
          <ul className="pq-rows" aria-label="What is post-quantum in Locksmith">
            {QUANTUM.rows.map((r) => (
              <li key={r.name}>
                <div>
                  <h3>{r.name}</h3>
                  <p>{r.text}</p>
                </div>
                <p className="pq-algs" aria-label={`${r.algs[0]} with ${r.algs[1]}`}>
                  <code data-pq>{r.algs[0]}</code>
                  <span aria-hidden="true">+</span>
                  <code>{r.algs[1]}</code>
                </p>
              </li>
            ))}
          </ul>
          <p className="sheet-foot">{QUANTUM.foot}</p>
        </div>
      </div>
    </section>
  );
}
