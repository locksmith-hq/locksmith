// The last stage before anything leaves the browser. Sentry's hooks (beforeSend, beforeBreadcrumb, beforeSendSpan,
// beforeAddRecordingEvent) see most data, but not all of it: replay's DOM snapshots and their page address, the
// replay event's list of URLs and the SDK's own session items never pass through them. So the transport scrubs every
// item of every envelope again, and drops what it cannot read, before handing it to the real transport.

import type { BrowserOptions } from "@sentry/react";
import { scrubDeep, scrubText } from "./scrub";

type TransportFactory = NonNullable<BrowserOptions["transport"]>;
type Transport = ReturnType<TransportFactory>;
type Envelope = Parameters<Transport["send"]>[0];
type Item = [Record<string, unknown>, unknown];

/**
 * A replay recording payload is a JSON header line, a newline, and the JSON list of rrweb events. Each part is
 * parsed and scrubbed field by field (a node's `href` loses its query and fragment); a part that does not parse is
 * scrubbed as text.
 */
function scrubRecording(payload: string): string {
  const at = payload.indexOf("\n");
  const parts = at === -1 ? [payload] : [payload.slice(0, at), payload.slice(at + 1)];
  return parts
    .map((part) => {
      try {
        return JSON.stringify(scrubDeep(JSON.parse(part) as unknown));
      } catch {
        return scrubText(part);
      }
    })
    .join("\n");
}

/** `envelope` with every item scrubbed. Binary items (a compressed replay, an attachment) are dropped, never sent unread. */
export function scrubEnvelope(envelope: Envelope): Envelope {
  const [headers, items] = envelope as unknown as [unknown, Item[]];
  const kept: Item[] = [];
  for (const [header, payload] of items) {
    if (typeof payload === "string") {
      const text = scrubRecording(payload);
      // The byte length is in the item header for these; it must match what is sent.
      kept.push(["length" in header ? { ...header, length: new TextEncoder().encode(text).length } : header, text]);
    } else if (payload instanceof Uint8Array || payload instanceof ArrayBuffer) {
      continue;
    } else {
      const { length: _length, ...rest } = header;
      kept.push([rest, scrubDeep(payload)]);
    }
  }
  return [headers, kept] as unknown as Envelope;
}

/** Wraps a Sentry transport factory so every envelope is scrubbed before it is sent (or tunnelled). */
export function scrubbingTransport(make: TransportFactory): TransportFactory {
  return (options) => {
    const inner = make(options);
    return {
      send: (envelope) => inner.send(scrubEnvelope(envelope)),
      flush: (timeout) => inner.flush(timeout),
    };
  };
}
