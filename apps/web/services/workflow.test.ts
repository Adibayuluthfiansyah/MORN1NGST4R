import { describe, expect, it } from "vitest";
import { previewOfflineSubdomains } from "./workflow";

describe("previewOfflineSubdomains", () => {
  it("separates valid, duplicate, and rejected lines and reports each rejection reason", () => {
    const result = previewOfflineSubdomains(
      "example.test",
      [
        "api.example.test",
        "API.example.test",
        "api.example.test",
        "http://bad-url",
        "evil.example.org",
        "# comment",
        "",
        "portal.example.test.",
      ].join("\n"),
    );

    expect(result.valid).toEqual(["api.example.test", "portal.example.test"]);
    expect(result.duplicates).toBe(2);
    expect(result.duplicateLines).toEqual(["API.example.test", "api.example.test"]);
    expect(result.errors).toEqual([
      { line: 4, raw: "http://bad-url", reason: "Invalid hostname syntax" },
      { line: 5, raw: "evil.example.org", reason: "Outside root domain example.test" },
    ]);
  });

  it("refuses to preview when the root domain is not a bare hostname", () => {
    const result = previewOfflineSubdomains("https://example.test", "api.example.test");
    expect(result.valid).toEqual([]);
    expect(result.duplicates).toBe(0);
    expect(result.errors[0]?.reason).toBe("Enter a valid root domain first.");
  });

  it("keeps the root domain itself out of the subdomain set", () => {
    const result = previewOfflineSubdomains("example.test", "example.test");
    expect(result.valid).toEqual([]);
    expect(result.errors[0]?.reason).toBe("Outside root domain example.test");
  });
});
