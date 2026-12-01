import { Blob as NodeBlob, File as NodeFile } from "node:buffer";

import { cleanup } from "@testing-library/react";
import { afterEach, beforeEach, vi } from "vitest";

// Node's Request (unlike a browser's) has no page URL to resolve "/api/..."
// against; resolve relative URLs as a page on http://localhost would.
const NodeRequest = globalThis.Request;
class PageRequest extends NodeRequest {
  constructor(input: RequestInfo | URL, init?: RequestInit) {
    super(typeof input === "string" ? new URL(input, "http://localhost").href : input, init);
  }
}

// jsdom's FormData, File and Blob can't be read by Node's Request (an upload's
// body never ends), so tests use Node's own, as one browser would.
const NodeFormData = (await new Response(new URLSearchParams()).formData()).constructor as typeof FormData;

beforeEach(() => {
  vi.stubGlobal("Request", PageRequest);
  vi.stubGlobal("FormData", NodeFormData);
  vi.stubGlobal("File", NodeFile);
  vi.stubGlobal("Blob", NodeBlob);
});

afterEach(() => {
  cleanup();
});
