// catalogue.py (the parts the engine reads): detection-catalogue ids per signal kind and per
// kill-chain stage. The tables come from Python through jsexport (generated/catalogue.json).

import CAT from "./generated/catalogue.json" with { type: "json" };
import { cmpStr } from "./pystr.js";

export const SIGNAL_IDS = CAT.SIGNAL_IDS;
export const STAGE_IDS = CAT.STAGE_IDS;
const SORTED = CAT._SORTED_IDS;

/** SIGNAL_IDS[kind] plus extra refs, sorted and unique */
export function signalIds(kind, refs = []) {
  if (!refs || !refs.length) return SORTED[kind] ? [...SORTED[kind]] : [];
  return [...new Set([...(SIGNAL_IDS[kind] || []), ...refs])].sort(cmpStr);
}
