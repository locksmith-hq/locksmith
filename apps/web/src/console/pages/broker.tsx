// Access Broker: databases and servers reached through brokered, recorded sessions. Sample data, except Sessions, which
// on a workspace connected to the API is ./broker-live.tsx.
// All five pages and their detail views read one shared store, so a change on one page shows on the others.
import "../settings.css";
import "./broker.css";
import type { Pages } from "../kit";
import { Resources } from "./broker/Resources";
import { Accounts } from "./broker/Accounts";
import { isLive } from "../live";
import { LiveSessions } from "./broker-live";
import { Sessions } from "./broker/Sessions";
import { Recordings } from "./broker/Recordings";
import { BrokerSettings } from "./broker/BrokerSettings";

export const pages: Pages = {
  "broker/resources": Resources,
  "broker/accounts": Accounts,
  "broker/sessions": (props) => (isLive() ? <LiveSessions {...props} /> : <Sessions {...props} />),
  "broker/recordings": Recordings,
  "broker/settings": BrokerSettings,
};
