import { CircleHelp } from "lucide-react";
import { AgentLogo } from "../Agents";
import { AGENTS, QUESTIONS } from "../content";

// Every answer open at once: the heading holds the left of the screen while the answers run down the right,
// since six short answers read faster than six closed rows. The agents are answered with their own marks.
export function Questions() {
  return (
    <section id="questions" className="ground-surface" aria-labelledby="questions-h">
      <div className="wrap questions">
        <div className="head">
          <h2 id="questions-h" className="icon-title">
            <CircleHelp aria-hidden="true" />
            {QUESTIONS.title}
          </h2>
        </div>
        <dl className="faq">
          {QUESTIONS.items.map((x) => (
            <div key={x.q}>
              <dt>{x.q}</dt>
              <dd>
                {x.a}
                {"agents" in x ? (
                  <span className="agents faq-agents">
                    {AGENTS.map((a) => (
                      <span key={a.name} title={a.name}>
                        <AgentLogo name={a.name} />
                      </span>
                    ))}
                  </span>
                ) : null}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </section>
  );
}
