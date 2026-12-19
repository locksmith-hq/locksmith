import { mount, Subpage } from "./pages";
import { Legal } from "./sections/Legal";

// Every legal page (/terms/, /privacy/, /acceptable-use/, /dpa/, /subprocessors/): Legal shows the one in the address.
mount(
  <Subpage>
    <Legal />
  </Subpage>,
);
