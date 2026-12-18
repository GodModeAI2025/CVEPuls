export const day = 86400000;
export const iso = date => new Date(date).toISOString().slice(0, 10);
export function beforeMonths(endExclusive, months) {
  const d = new Date(endExclusive);
  const target = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - months, 1));
  const last = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth()+1, 0));
  target.setUTCDate(Math.min(last.getUTCDate(), d.getUTCDate()));
  return iso(target);
}
export function rangeStart(stop, range) {
  return String(range)==='30' ? iso(Date.parse(stop)-30*day) : beforeMonths(stop,Number(range));
}
export function period(now, months=6) {
  const stop=iso(now), start=rangeStart(stop,months);
  return {start, stop, from:iso(Date.parse(start)-6*day)};
}
