import { test } from "node:test";
import assert from "node:assert/strict";
import { csrfToken, errorText, qs } from "../lib/api.ts";
import { accountTarget, isoInDays, statusLabel, STATUSES } from "../lib/format.ts";

test("csrf token is read from its cookie only", () => {
  assert.equal(csrfToken("a=1; cloudsec_csrf=abc%3D; cloudsec_session=zzz"), "abc=");
  assert.equal(csrfToken("cloudsec_session=zzz"), "");
  assert.equal(csrfToken("xcloudsec_csrf=nope"), "");
});

test("validation errors become readable text", () => {
  assert.equal(errorText("plain"), "plain");
  assert.equal(errorText([{ loc: ["body", "attestation"], msg: "too short" }]), "attestation: too short");
  assert.equal(errorText({ weird: true }), "Request failed.");
});

test("query strings drop empty values and encode the rest", () => {
  assert.equal(qs({ a: "", b: undefined, c: null, d: 0, e: "x y&z" }), "?d=0&e=x+y%26z");
  assert.equal(qs({}), "");
});

test("all eight finding statuses from the spec are offered", () => {
  assert.deepEqual(
    STATUSES.map((s) => s.label),
    ["Open", "Acknowledged", "In Progress", "Fixed", "Retest Required", "Reopened", "Accepted Risk", "False Positive"],
  );
  assert.equal(statusLabel("accepted_risk"), "Accepted Risk");
});

test("scope helpers", () => {
  assert.deepEqual(accountTarget("aws", "123456789012"), { type: "cloud_account", provider: "aws", value: "123456789012" });
  assert.equal(isoInDays(1, new Date("2026-01-01T00:00:00Z")), "2026-01-02T00:00:00.000Z");
});
