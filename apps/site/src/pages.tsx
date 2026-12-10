import { StrictMode, useState } from "react";
import type { ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { Closing, Join } from "./sections/Closing";
import { Nav } from "./sections/Nav";
import "./site.css";
import type { Joined } from "./Waitlist";

/** Renders a page into #root. */
export function mount(page: ReactNode) {
  createRoot(document.getElementById("root")!).render(<StrictMode>{page}</StrictMode>);
}

/** A page of its own beside the home page: the same nav and footer around its sections. */
export function Subpage({ children }: { children: ReactNode }) {
  const [joined, setJoined] = useState<Joined | null>(null);
  return (
    <>
      <a href="#main" className="skip">
        Skip to the content
      </a>
      <Nav />
      <main id="main">
        {children}
        <Join joined={joined} onJoined={setJoined} />
      </main>
      <Closing />
    </>
  );
}
