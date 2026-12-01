import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import { compareAmounts, formatAmount } from "@/lib/money";

const cases = JSON.parse(readFileSync(resolve(__dirname, "../../../contract/validation-cases.json"), "utf8"));

describe("formatAmount", () => {
  it.each([
    ["0", "₹0.00"],
    ["0.5", "₹0.50"],
    ["0.05", "₹0.05"],
    ["5000", "₹5,000.00"],
    ["10000.00", "₹10,000.00"],
    ["123456.78", "₹1,23,456.78"],
    ["9999999.99", "₹99,99,999.99"],
    ["0005.00", "₹5.00"],
    // Larger than any single amount but possible as a treasury balance: exact, no float rounding.
    ["90071992547409.93", "₹9,00,71,99,25,47,409.93"],
  ])("%s → %s", (input, want) => expect(formatAmount(input)).toBe(want));

  it("formats every valid amount from the shared cases", () => {
    for (const v of cases.fields.amount.valid as string[]) expect(formatAmount(v)).toMatch(/^₹[0-9,]+\.[0-9]{2}$/);
  });

  it("leaves anything that isn't an amount as it is", () => {
    for (const v of ["", "-5", "1e9", "NaN", "1,000"]) expect(formatAmount(v)).toBe(v);
  });
});

describe("compareAmounts", () => {
  it.each([
    ["25000.00", "25000", 0],
    ["25000.01", "25000.00", 1],
    ["0005.00", "5", 0],
    ["9999.99", "10000", -1],
    ["0.5", "0.05", 1],
    ["100", "99.99", 1],
    ["1", "1.00", 0],
  ])("%s vs %s → %i", (a, b, want) => {
    expect(compareAmounts(a, b)).toBe(want);
    expect(compareAmounts(b, a)).toBe(-want || 0);
  });
});
