// The shape of one integration: an IDE, a chat app or an agent framework that connects to Locksmith over MCP.
// An entry is data plus small templates. It never builds JSON or TOML by hand: a `config` method returns an object
// and the renderer serializes it, so a new entry cannot produce a file that does not parse.

/** Where the client connects. Filled in by the deployment (cloud or on-premise), never by an entry. */
export type Server =
  | HttpServer
  | {
      transport: "stdio";
      name: string;
      /** The local command, e.g. `smith`, and its arguments, e.g. `["mcp"]`. */
      command: string;
      args: string[];
    };

export type HttpServer = {
  transport: "http";
  /** The server's name in the client's config, e.g. `locksmith`. */
  name: string;
  /** This deployment's MCP address, e.g. `https://gateway.example.com/mcp`. */
  url: string;
} & SignIn;

type SignIn =
  /** The client signs in through the browser. */
  | {
      auth: "oauth";
      /** A Claude plugin with this address built in, when the deployment publishes one: the marketplace to add
       * (`owner/repo`) and the plugin to install (`name@marketplace`). */
      claudePlugin?: { marketplace: string; plugin: string };
    }
  /** Code that runs without a user signs in with its agent's id and enrollment secret (OAuth client credentials) and
   * renews by itself. `issuer` is the only place a client may send that secret. */
  | { auth: "agent"; issuer: string }
  /** The client sends a bearer token it was given. `tokenEnv` is the environment variable that holds it: snippets name
   * it and never hold a token themselves. */
  | { auth: "token"; tokenEnv: string };

/** A template returns null when the method does not apply to this server (for example a deeplink for stdio). */
type Template<T> = (s: Server) => T | null;

/** What to do after it; a function when that depends on how the client signs in. */
type Note = string | Template<string>;

export type Method =
  /** A listing in the client's own marketplace or directory: one click to install. */
  | { kind: "marketplace"; label: string; href: Template<string>; note?: Note }
  /** A link that opens the client, or its settings page on the web, with the server filled in. */
  | { kind: "deeplink"; label: string; href: Template<string>; note?: Note }
  /** Steps in the client's settings screen. */
  | { kind: "steps"; label: string; steps: Template<string[]>; note?: Note }
  /** A shell command. */
  | { kind: "cli"; label: string; command: Template<string>; note?: Note }
  /** A config file: the renderer serializes `value` as `format`. */
  | {
      kind: "config";
      label: string;
      file: string;
      format: "json" | "toml";
      value: Template<Record<string, unknown>>;
      note?: Note;
    }
  /** Code for an agent framework. String values go through `lit` so they are quoted correctly. */
  | { kind: "code"; label: string; language: "typescript" | "python"; code: Template<string>; note?: Note };

export interface Integration {
  /** Lower-case, unique; also the file name under `catalog/`. */
  id: string;
  name: string;
  kind: "ide" | "app" | "framework";
  /** The client's own documentation for adding an MCP server. */
  docs: string;
  /** Methods in the order a person should prefer them: marketplace, deeplink, steps, cli, config, code. */
  methods: Method[];
}

/** One method, ready to show. */
export interface Rendered {
  kind: Method["kind"];
  label: string;
  note?: string;
  /** For marketplace and deeplink. */
  href?: string;
  /** What to show or copy: a command, a file's contents, code or numbered steps. */
  text?: string;
  /** For config: the file to put `text` in. */
  file?: string;
  /** For config and code: the language of `text`. */
  language?: string;
}
