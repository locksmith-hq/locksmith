import { useState } from "react";
import { Closing, Join } from "./sections/Closing";
import { Frame } from "./sections/Frame";
import { Hero } from "./sections/Hero";
import { Leak } from "./sections/Leak";
import { Mcp } from "./sections/Mcp";
import { Nav } from "./sections/Nav";
import { Open } from "./sections/Open";
import { Platform } from "./sections/Platform";
import { Quantum } from "./sections/Quantum";
import { Questions } from "./sections/Questions";
import { Readers } from "./sections/Readers";
import { Secrets } from "./sections/Secrets";
import { Ways } from "./sections/Ways";
import { Why } from "./sections/Why";
import type { Joined } from "./Waitlist";

// The home page, top to bottom (Products and Pricing are pages of their own, see pages.tsx): every section is one screen tall (Ways holds two while its steps open). To grow it,
// add a section file and a line here, and a link in Nav.tsx if it deserves one. The words are in content.ts.
export function App() {
  // The email that joined, shared by the two copies of the form.
  const [joined, setJoined] = useState<Joined | null>(null);
  return (
    <>
      <a href="#main" className="skip">
        Skip to the content
      </a>
      <Nav />
      <main id="main">
        <Hero joined={joined} onJoined={setJoined} />
        <Why />
        <Leak />
        <Frame />
        <Ways />
        <Mcp />
        <Platform />
        <Secrets />
        <Readers />
        <Quantum />
        <Open />
        <Questions />
        <Join joined={joined} onJoined={setJoined} />
      </main>
      <Closing />
    </>
  );
}
