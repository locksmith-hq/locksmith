// What a change does to the sample.
import { ME, allowed, finalText, idOf, liveLines, type Line, type Sess, type SetWorld, type World } from "./sample";
import { NOW, type PageProps } from "../../kit";

/** A line is blocked when it contains a blocked command; otherwise it may carry its own flag. */
export const flagOf = (l: Line, blocked: string[]): { text: string; hard: boolean } | null => {
  if (l[3]) return null;
  const b = blocked.find((x) => l[1].toLowerCase().includes(x.toLowerCase()));
  return b
    ? { text: `Blocked: never ran. It contains “${b}”, which is on the blocked list.`, hard: true }
    : l[2]
      ? { text: l[2], hard: false }
      : null;
};

/** Ends live sessions and records why. The broker rotates the account password after every session. */
export function endSessions(w: World, pick: (s: Sess) => boolean, how: string): World {
  const hit = w.sess.filter((s) => s.ended === null && pick(s));
  if (!hit.length) return w;
  const ids = new Set(hit.map((s) => s.id));
  const recs = { ...w.recs };
  for (const s of hit) recs[s.id] = [...liveLines(s), [NOW - s.started, finalText(how), undefined, true]];
  return { ...w, recs, sess: w.sess.map((s) => (ids.has(s.id) ? { ...s, ended: NOW, how } : s)) };
}
export const openSession = (w: World, who: string, acct: string, reason: string, by: string): World => {
  const a = w.accts.find((x) => x.id === acct);
  if (!a) return w;
  const s: Sess = {
    id: `ses_9${String(w.seq).padStart(2, "0")}`,
    who,
    acct: a.name,
    res: a.res,
    started: NOW,
    ended: null,
    how: "",
    reason,
    by,
  };
  return { ...w, seq: w.seq + 1, sess: [s, ...w.sess] };
};
export const setWho = (w: World, id: string, who: string[]): World => {
  const accts = w.accts.map((a) => (a.id === id ? { ...a, who } : a));
  const a = accts.find((x) => x.id === id);
  return a ? endSessions({ ...w, accts }, (s) => idOf(s) === id && !allowed(a, s.who), "Access removed") : w;
};
export const removeAcct = (w: World, id: string): World => {
  const n = endSessions(w, (s) => idOf(s) === id, "Account removed");
  return { ...n, accts: n.accts.filter((a) => a.id !== id), reqs: n.reqs.filter((r) => r.acct !== id) };
};
export const removeRes = (w: World, name: string): World => {
  const n = endSessions(w, (s) => s.res === name, "Resource removed");
  return {
    ...n,
    res: n.res.filter((r) => r.name !== name),
    accts: n.accts.filter((a) => a.res !== name),
    reqs: n.reqs.filter((r) => !r.acct.endsWith(`@${name}`)),
  };
};
export const terminate = (set: SetWorld, s: Sess, say: PageProps["say"]) => {
  set((w) => endSessions(w, (x) => x.id === s.id, `Terminated by ${ME}`));
  say(`Ended ${s.who}'s session on ${s.res}`);
};

export async function copyText(text: string, what: string, say: PageProps["say"]) {
  try {
    await navigator.clipboard.writeText(text);
    say(`${what} copied`);
  } catch {
    say(`Could not copy the ${what.toLowerCase()}: the browser blocked clipboard access. Select it and copy by hand.`);
  }
}
export function saveText(name: string, text: string, say: PageProps["say"]) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  say(`Downloaded ${name}`);
}
