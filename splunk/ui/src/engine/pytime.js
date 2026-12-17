// datetime.fromtimestamp(t, tz=timezone.utc) and strftime, as Python formats them. Python
// rounds the fraction to whole microseconds (half-even) before splitting the time, so a time a
// hair below a second boundary lands on the next second (sessionize.utcSeconds).

import { utcSeconds } from "./sessionize.js";

const pad = (n, w = 2) => String(n).padStart(w, "0");

/** {year, month, day, hour, minute, second, weekday (Monday 0)} of an epoch time, UTC */
export function utcParts(t) {
  const d = new Date(utcSeconds(t) * 1000);
  return { year: d.getUTCFullYear(), month: d.getUTCMonth() + 1, day: d.getUTCDate(),
    hour: d.getUTCHours(), minute: d.getUTCMinutes(), second: d.getUTCSeconds(),
    weekday: (d.getUTCDay() + 6) % 7 };
}

/** strftime with %Y %m %d %H %M %S %% (the directives the engine uses), UTC */
export function strftime(t, fmt) {
  const p = utcParts(t);
  return fmt.replace(/%([YmdHMS%])/g, (_, c) => {
    switch (c) {
      case "Y": return pad(p.year, 4);
      case "m": return pad(p.month);
      case "d": return pad(p.day);
      case "H": return pad(p.hour);
      case "M": return pad(p.minute);
      case "S": return pad(p.second);
      default: return "%";
    }
  });
}

/** "%Y-%m-%dT%H:%M:%SZ" (engine._iso) */
export const isoZ = (t) => strftime(t, "%Y-%m-%dT%H:%M:%SZ");
