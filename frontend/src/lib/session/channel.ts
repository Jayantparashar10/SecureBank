// Cross-tab messages on BroadcastChannel('sb-session').
// Same-origin only by design; messages are still checked before use.

export const SESSION_CHANNEL = "sb-session";

export type SessionMessage =
  | { type: "signed-out" }
  | { type: "expiry"; idle: string; absolute: string }; // a request in another tab extended the session

function isMessage(m: unknown): m is SessionMessage {
  const msg = m as SessionMessage | null;
  if (msg?.type === "signed-out") return true;
  return msg?.type === "expiry" && typeof msg.idle === "string" && typeof msg.absolute === "string";
}

export function broadcast(msg: SessionMessage) {
  if (typeof BroadcastChannel === "undefined") return; // only this tab, then
  const channel = new BroadcastChannel(SESSION_CHANNEL);
  channel.postMessage(msg);
  channel.close();
}

// listen calls onMessage for each valid message from another tab; returns a stop function.
export function listen(onMessage: (msg: SessionMessage) => void): () => void {
  if (typeof BroadcastChannel === "undefined") return () => {};
  const channel = new BroadcastChannel(SESSION_CHANNEL);
  channel.onmessage = (e: MessageEvent) => {
    if (isMessage(e.data)) onMessage(e.data);
  };
  return () => channel.close();
}
