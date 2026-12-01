// Money stays a string end to end, never a float. The API's
// amounts match ^[0-9]{1,7}(\.[0-9]{1,2})?$ or are larger balances with two
// decimals; formatting only regroups the digits, it never computes.

const rupees = new Intl.NumberFormat("en-IN");
const AMOUNT = /^([0-9]+)(?:\.([0-9]{1,2}))?$/;

// formatAmount turns "1234567.5" into "₹12,34,567.50" (Indian digit grouping).
export function formatAmount(amount: string): string {
  const m = AMOUNT.exec(amount);
  if (!m) return amount; // never guess at something that isn't an amount
  return `₹${rupees.format(BigInt(m[1]))}.${(m[2] ?? "").padEnd(2, "0")}`;
}

// compareAmounts orders two amount strings (-1, 0, 1) by their digits alone:
// no conversion to numbers, so no rounding. Both must match AMOUNT.
export function compareAmounts(a: string, b: string): number {
  const norm = (s: string) => {
    const m = AMOUNT.exec(s);
    if (!m) throw new Error("not an amount");
    return { int: m[1].replace(/^0+(?=\d)/, ""), frac: (m[2] ?? "").padEnd(2, "0") };
  };
  const x = norm(a);
  const y = norm(b);
  if (x.int.length !== y.int.length) return x.int.length < y.int.length ? -1 : 1;
  const ax = x.int + x.frac;
  const by = y.int + y.frac;
  return ax === by ? 0 : ax < by ? -1 : 1;
}
