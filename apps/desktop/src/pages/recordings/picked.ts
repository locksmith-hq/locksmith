// What the user looks at in the panel. The list of findings, both graphs and the box of facts all show the same one.

/** `rows`: the recording findings it is about, which light up everywhere. */
export interface Picked {
  rows: string[];
  /** The command, as the Execution timeline knows it. */
  run?: string;
  /** The part of the Secret path, when that was clicked. */
  part?: string;
}
