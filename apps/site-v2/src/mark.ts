// The Locksmith mark as an SVG string, for a page with no React. The geometry is the design system's
// (design-system/ui/src/mark, docs/brand/gen.py): an outer ring in six segments, six bolts thrown out through
// its gaps, an inner ring and a keyhole hub. The classes are the kit's, so `data-open` turns the ring and
// withdraws the bolts the same way.
const C = 60;

function ring(r: number, n: number, gap: number, off: number) {
  const pt = (a: number) =>
    [C + r * Math.cos((a * Math.PI) / 180), C + r * Math.sin((a * Math.PI) / 180)].map((v) => v.toFixed(2)).join(" ");
  let d = "";
  for (let i = 0; i < n; i++) {
    const a0 = off + (i * 360) / n + gap / 2;
    const a1 = off + ((i + 1) * 360) / n - gap / 2;
    d += `M${pt(a0)}A${r} ${r} 0 0 1 ${pt(a1)}`;
  }
  return d;
}

export function mark(small = false): string {
  const [w, rIn, rOut] = small ? [10, 26, 53] : [7, 25, 52];
  const bolts = [0, 1, 2, 3, 4, 5]
    .map(
      (i) =>
        `<g transform="rotate(${-90 + i * 60} 60 60)"><line class="ls-vm-bolt" x1="${C + rIn}" y1="${C}" x2="${C + rOut}" y2="${C}" style="transform-origin:${C + rIn}px ${C}px"/></g>`,
    )
    .join("");
  return (
    `<svg class="ls-vault-mark" data-open="false" viewBox="0 0 120 120" aria-hidden="true">` +
    `<g fill="none" stroke="currentColor" stroke-width="${w}">` +
    `<path class="ls-vm-ring" d="${small ? ring(40, 6, 30, -90) : ring(42, 6, 20, -90)}"/>` +
    (small ? "" : `<path class="ls-vm-inner" d="${ring(25, 6, 22, -60)}"/>`) +
    bolts +
    `</g><g fill="currentColor"><circle cx="60" cy="56" r="8.5"/><path d="M55.5 59L53 74H67L64.5 59Z"/></g></svg>`
  );
}
