// @vitest-environment node
import { renderToString } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { OtpInput } from "@/components/bank/OtpInput";

// input-otp sets inline styles; a style attribute in server HTML breaks the
// strict CSP (no 'unsafe-inline'), so the boxes render in the browser only.
describe("OtpInput on the server", () => {
  it("renders no style attribute (the strict CSP would refuse it)", () => {
    const html = renderToString(<OtpInput id="c" value="" onChange={() => {}} />);
    expect(html).not.toMatch(/style=/);
    expect(html).not.toContain("<input");
  });
});
