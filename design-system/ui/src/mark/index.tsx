import { useRef } from "react";
import type { ComponentProps } from "react";
import { cn } from "cn";

// The Locksmith mark: a round vault dial. Outer ring in six segments, an inner ring, six bolts thrown out through
// the outer ring's gaps, a keyhole hub. The bolts are in the brand colour; the rings and hub take the text colour.
// `small` is the bolder cut for 16-42px, with no inner ring. Geometry matches docs/brand/gen.py.
//
// The mark has one motion, the same everywhere it moves: with the bolts in, the outer ring turns a sixth of a turn
// clockwise, then the inner ring a sixth of a turn counter-clockwise, then the bolts throw out, and later draw back
// in. `animated` loops it (loaders, heroes); `open` plays it step by step: opening draws the bolts in, closing
// plays the turns and throws the bolts. Both rings have six-fold symmetry, so every turn lands on the same picture.
const C = 60;

function ring(r: number, n: number, gap: number, off: number) {
  const pt = (a: number) =>
    [C + r * Math.cos((a * Math.PI) / 180), C + r * Math.sin((a * Math.PI) / 180)].map((v) => v.toFixed(2)).join(" ");
  let d = "";
  for (let i = 0; i < n; i++) {
    const a0 = off + (i * 360) / n + gap / 2,
      a1 = off + ((i + 1) * 360) / n - gap / 2;
    d += `M${pt(a0)}A${r} ${r} 0 0 1 ${pt(a1)}`;
  }
  return d;
}

const OUTER = ring(42, 6, 20, -90),
  OUTER_SMALL = ring(40, 6, 30, -90),
  INNER = ring(25, 6, 22, -60),
  INNER_SMALL = ring(24, 6, 30, -60);

export interface MarkProps extends Omit<ComponentProps<"svg">, "children"> {
  /** Draws the unlocked mark: the bolts withdraw. Closing plays the motion's steps: outer ring, inner ring with the bolts, then the bolts throw out. */
  open?: boolean;
  /** The bolder cut, for sizes from 16 to 42 pixels. */
  small?: boolean;
  /**
   * Loops the mark's motion: outer ring clockwise, inner ring counter-clockwise, bolts out, bolts in. The small cut
   * gains its inner ring for it. Under reduced motion the mark stays still.
   */
  animated?: boolean;
  /** Draws the bolts in the text colour too: for a mark that carries a state colour, or sits inline in text. */
  mono?: boolean;
  /**
   * Width and height in pixels.
   * @default 32
   */
  size?: number;
}

export function Mark({
  open = false,
  small = false,
  animated = false,
  mono = false,
  size = 32,
  className,
  ...props
}: MarkProps) {
  const [w, rIn, rOut] = small ? [10, 26, 53] : [7, 25, 52];
  // The rings never turn back: every close adds a sixth of a turn to each (outer clockwise, inner counter-clockwise),
  // which lands on the same picture.
  const turns = useRef(0);
  const was = useRef(open);
  if (was.current !== open) {
    was.current = open;
    if (!open) turns.current += 1;
  }
  const inner = !small ? INNER : animated ? INNER_SMALL : null;
  return (
    <svg
      data-slot="mark"
      className={cn("ls-vault-mark", className)}
      data-open={open}
      data-animated={animated || undefined}
      data-mono={mono || undefined}
      width={size}
      height={size}
      viewBox="0 0 120 120"
      aria-hidden="true"
      {...props}
    >
      <g fill="none" stroke="currentColor" strokeWidth={w}>
        {/* The bolts ride on the inner ring: they turn with it, then throw out through the outer ring's gaps. */}
        <g className="ls-vm-bolts" style={{ transform: `rotate(${turns.current * -60}deg)` }}>
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <g key={i} transform={`rotate(${-90 + i * 60} 60 60)`}>
              <line
                className="ls-vm-bolt"
                x1={C + rIn}
                y1={C}
                x2={C + rOut}
                y2={C}
                style={{ transformOrigin: `${C + rIn}px ${C}px` }}
              />
            </g>
          ))}
        </g>
        {/* The rings are painted after the bolts, so a bolt never covers a ring. */}
        <path
          className="ls-vm-ring"
          d={small ? OUTER_SMALL : OUTER}
          style={{ transform: `rotate(${turns.current * 60}deg)` }}
        />
        {inner && (
          <path
            className="ls-vm-inner"
            d={inner}
            strokeWidth={small ? 7 : undefined}
            style={{ transform: `rotate(${turns.current * -60}deg)` }}
          />
        )}
      </g>
      <g fill="currentColor">
        <circle cx="60" cy="56" r="8.5" />
        <path d="M55.5 59L53 74H67L64.5 59Z" />
      </g>
    </svg>
  );
}
