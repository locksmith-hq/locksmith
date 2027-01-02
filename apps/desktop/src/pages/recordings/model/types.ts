// What a recording holds.
import type { Source } from "./under";

// What a recording of an agent says (recordings.tsx): its lines, as the recorder on the computer wrote them, turned
// into the commands the agent ran and what each one did. The kinds of line are those of
// `agent-audit/crates/agent-audit-core/src/row.rs`; a kind this file does not know is left out, never an error.

/** One line of a recording. */
import type { SubAgent } from "./sub-agents";

export interface Row {
  /** Nanoseconds since 1970, UTC. */
  t: number;
  pid: number;
  do: string;
  [key: string]: unknown;
}

export type Kind = "file" | "read" | "network" | "process";

/** A secret that was in a file or in what was sent: which one, never its value. */
export interface Held {
  /** What the file calls it, or else what kind of key it is. */
  name: string;
  /** The file it came from, when that is another one. */
  from?: string;
  line?: number;
}

/** One thing a command did, in words. */
export interface Deed {
  /** In seconds. */
  t: number;
  kind: Kind;
  verb: string;
  what: string;
  /** What the file or the connection held, its secrets already taken out on the computer. */
  text?: string;
  bytes?: number;
  /** The files whose secrets were in it: a secret left the computer. */
  secretsOf?: string[];
  /** The files whose secrets may have been in it: the program had them, and what it sent could not be read. */
  maybe?: string[];
  /** The secrets that were in it. */
  held?: Held[];
  /** The file holds secrets, and the command read it, was refused, or was stopped by Locksmith. */
  secret?: "read" | "refused" | "blocked";
  /** The file was a temporary one, into which a secret was copied. */
  temporary?: boolean;
  /** A shell read it by itself. */
  shell?: boolean;
  /** Shells of the agent read it each time they start, whatever they run. */
  startup?: boolean;
  times: number;
  /** The packed names of files that were only counted: `namesOf` reads them. */
  listed?: string[];
  /** A file the agent keeps for itself, which no tool call asked for. */
  own?: boolean;
}

/** A command, from its start to its end, with what it did itself. */
export interface Command {
  id: number;
  pid: number;
  t: number;
  /** When it ended, or its tool call did, once that is known. */
  until?: number;
  text: string;
  /** What really ran, when that is not the words the tool was asked with. */
  ran?: string;
  /** The command that started it. */
  parent?: Command;
  /** The agent itself, not something it ran. */
  agent?: boolean;
  /** A program of the agent's package that only starts it. */
  starter?: boolean;
  /** How the agent was started, with its request when that was given there. */
  startedAs?: string;
  /** It was not started by the agent: it opened this file, which the agent wrote. */
  through?: string;
  /** Its name, when it began before what is loaded and its command line is not known. */
  program?: string;
  /** The agent did not start it, as the recorder says, also when the line that names it (`through`) is not loaded. */
  linked?: boolean;
  /** It is the Locksmith app itself, by its signature: what it reads is not reported as read secrets. */
  ours?: boolean;
  /** The tool the agent called for it, when its hooks said so. */
  tool?: string;
  /** The agent did it in its own process: reading or editing a file, mostly. */
  inside?: boolean;
  /** The agent's own housekeeping: no tool call asked for it. */
  upkeep?: boolean;
  /** It ran while one tool call did, whose words do not name it: it may be that call's, or the agent's own. */
  meanwhile?: boolean;
  /** The id of the tool call it was started for, when the agent puts that in its environment. */
  forCall?: string;
  /** The id of the tool call that it stands for. */
  call?: string;
  /** How it failed; a command that ended well has none. */
  failed?: string;
  /** The conversation of the tool call it belongs to, by the agent's own id. */
  conversation?: string;
  /** The sub-agent that made that call. None when the agent itself did, or when nobody says. */
  sub?: SubAgent;
  /** The call started a sub-agent: what that one is called, and empty where it has no name. */
  starts?: string;
  deeds: Deed[];
  /** Files of the system and of installed packages it read. */
  routine: number;
}

/** What the user wrote or the agent answered: how it begins, secrets already taken out on the computer. */
export interface Word {
  /** In seconds. */
  t: number;
  by: "user" | "agent";
  /** Empty in recordings from before the recorder kept it. */
  text: string;
  /** How long all of a prompt was, in characters. */
  chars?: number;
  /** The agent's own program wrote this prompt, to tell of work that ended for instance. */
  automatic?: boolean;
  /** The conversation, by the agent's own id. */
  session: string;
}

export interface Story {
  agent: string;
  platform: string;
  /** In seconds. */
  from: number;
  to: number;
  /** What the agent was asked to do, when that was given as it was started. */
  asked?: string;
  /** Whether the recording has its last line. */
  ended: boolean;
  /** Programs that were still running then: more than none means that recording stopped before they did. */
  running: number;
  commands: Command[];
  /** Whether anything said which tools the agent called. Without that nobody can say what is housekeeping. */
  hooked: boolean;
  /** Where the tool calls come from. */
  sources: Source[];
  /** Which conversation the agent worked on from when on, by the agent's own id. In seconds. */
  conversations: { t: number; id: string }[];
  /** Prompts and final answers, in order. */
  talk: Word[];
  /** Actions that were too fast to be written down. */
  lost: number;
  /** Lines that only the computer has: a server gets the ones about a secret. */
  elsewhere: number;
  /** Lines that could not be read. */
  unread: number;
  /** What came before this moment is not loaded, so the story leaves it out. In seconds. */
  since?: number;
}

/** A page of a recording, read from its end back: the newest first, then what `next` comes before. */
export interface Lines {
  body: string;
  next: number | null;
  /** How the recording began: with the newest page of one that has more. */
  start?: { body: string };
  /** Where what is written after it begins. */
  end?: number;
}

/** One answer among the `rows`: where it begins, which is what the older ones come before, and what it added. */
export interface Page {
  from: number;
  rows: number;
  /** In characters. */
  size: number;
  unread: number;
}

/** What is loaded of a recording: its end, and as much before that as was asked for. */
export interface Loaded {
  rows: Row[];
  /** What the rows came in, the oldest first. */
  pages: Page[];
  /** The first lines, which name the agent and its process, while they are not part of `rows`. */
  start: Row[];
  unread: number;
  next: number | null;
  /** Where what is written after it begins. */
  end?: number;
}
