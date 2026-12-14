import { Fragment } from "react";
import { Mark } from "@locksmith-hq/ui/mark";
import type { CSSProperties } from "react";
import { Agents } from "../Agents";
import { Collage } from "../Collage";
import { HeroDust } from "../Particles";
import { HERO } from "../content";
import { Waitlist } from "../Waitlist";
import type { WaitlistProps } from "../Waitlist";
import { FIELD } from "./Nav";

const at = (i: number) => ({ "--i": i }) as CSSProperties;

// The first screen, alone: what Locksmith is and the one action on the left, the vault dial on the right. On
// load the headline rises word by word, the rest follows, and the dial settles; then it stands.
export function Hero(props: Pick<WaitlistProps, "joined" | "onJoined">) {
  return (
    <section className="hero" id="top" data-enter aria-labelledby="hero-h">
      <HeroDust />
      <div className="wrap">
        <div className="hero-text hero-grid">
          <div className="hero-words">
            <h1 id="hero-h" aria-label={HERO.title}>
              {HERO.title.split(" ").map((word, i) => (
                <Fragment key={i}>
                  <span className="word" aria-hidden="true">
                    <span style={at(i)}>{word}</span>
                  </span>{" "}
                </Fragment>
              ))}
            </h1>
            <p className="hero-lead enter" style={at(1)}>
              {HERO.lead}
            </p>
          </div>
          <div className="hero-action enter" style={at(2)}>
            <Waitlist {...props} field={FIELD} layout="row" />
          </div>
          <div className="hero-agents enter" style={at(3)}>
            <Agents />
            {/* Ferris, the Rust crab (CC0, rustacean.net): everything that touches a plaintext secret is Rust. */}
            <p className="rust">
              <span>
                <strong>{HERO.rust.name}</strong> {HERO.rust.text}
              </span>
              <img src="/rust/ferris.svg" alt="" width={48} height={32} />
            </p>
            <a className="rust pq-badge" href="#quantum">
              <span className="pq-mark" aria-hidden="true">
                <Mark small mono size={20} />
              </span>
              <span>
                <strong>{HERO.quantum.name}</strong> {HERO.quantum.text}
              </span>
            </a>
          </div>
          <Collage unlocked={Boolean(props.joined)} />
        </div>
      </div>
    </section>
  );
}
