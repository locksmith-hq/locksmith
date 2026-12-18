// The stack's Valkey, read the way an operator would: one RESP command at a time over a plain loopback socket, so a
// test can check what the gateways keep in their shared store. No client library: the replies needed are arrays of
// bulk strings and integers.
import { connect } from "node:net";
import { DEV } from "../stacks";

type Reply = string | number | null | Reply[];

function encode(args: string[]): string {
  return `*${args.length}\r\n${args.map((a) => `$${Buffer.byteLength(a)}\r\n${a}\r\n`).join("")}`;
}

/** Parses one reply from `buf` at `at`; returns it and where it ends, or undefined when more bytes are needed. */
function parse(buf: Buffer, at = 0): [Reply, number] | undefined {
  const eol = buf.indexOf("\r\n", at);
  if (eol < 0) return undefined;
  const line = buf.toString("utf8", at + 1, eol);
  switch (buf.toString("latin1", at, at + 1)) {
    case "+":
      return [line, eol + 2];
    case "-":
      throw new Error(`valkey: ${line}`);
    case ":":
      return [Number(line), eol + 2];
    case "$": {
      const n = Number(line);
      if (n < 0) return [null, eol + 2];
      if (buf.length < eol + 2 + n + 2) return undefined;
      return [buf.toString("utf8", eol + 2, eol + 2 + n), eol + 2 + n + 2];
    }
    case "*": {
      const n = Number(line);
      if (n < 0) return [null, eol + 2];
      const items: Reply[] = [];
      let pos = eol + 2;
      for (let i = 0; i < n; i++) {
        const r = parse(buf, pos);
        if (!r) return undefined;
        items.push(r[0]);
        pos = r[1];
      }
      return [items, pos];
    }
    default:
      throw new Error("valkey: unexpected reply");
  }
}

/** Sends one command and resolves with its reply. */
export function valkey(...args: string[]): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const sock = connect(DEV.valkey.port, DEV.valkey.host);
    let buf = Buffer.alloc(0);
    sock.setTimeout(5000, () => sock.destroy(new Error("valkey: no answer in 5 s")));
    sock.on("error", reject);
    sock.on("data", (d) => {
      buf = Buffer.concat([buf, d]);
      try {
        const r = parse(buf);
        if (!r) return;
        sock.end();
        resolve(r[0]);
      } catch (e) {
        sock.destroy();
        reject(e);
      }
    });
    sock.write(encode(args));
  });
}

/** Every key matching `pattern` (SCAN, so a large store is not blocked). */
export async function keys(pattern: string): Promise<string[]> {
  const out: string[] = [];
  let cursor = "0";
  do {
    const [next, batch] = (await valkey("SCAN", cursor, "MATCH", pattern, "COUNT", "1000")) as [string, string[]];
    out.push(...batch);
    cursor = next;
  } while (cursor !== "0");
  return out;
}

/** Milliseconds a key has left: -1 without a TTL, -2 when it does not exist. */
export const pttl = async (key: string) => (await valkey("PTTL", key)) as number;
