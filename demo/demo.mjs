const fixture = "Lab: catalog.example.test\nSession: signed out\nObserved: sample inventory entry LAB-ITEM-01\nExpected: inventory entries require sign-in.";
const expectedDigest = "120e66ffc134a1b2e8a9492d88e335c9e9ac602b641cef5ec2c60f18d4327cb1";
const byId = (id) => document.getElementById(id);
const steps = [...document.querySelectorAll(".steps li")];
let digest = "";
let reportURL;

function showStep(index) {
  steps.forEach((step, position) => {
    if (index === position) step.setAttribute("aria-current", "step");
    else step.removeAttribute("aria-current");
  });
}

byId("evidence").textContent = fixture;

byId("check").addEventListener("click", async () => {
  byId("check").disabled = true;
  try {
    const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(fixture));
    digest = [...new Uint8Array(hash)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    if (digest !== expectedDigest) throw new Error("Evidence changed");
    byId("state").textContent = "Awaiting human verification";
    byId("feedback").textContent = "Sample evidence matches the recorded SHA-256 digest.";
    byId("evidence-stage").hidden = true;
    byId("review-stage").hidden = false;
    byId("reviewed").focus();
    showStep(1);
  } catch {
    digest = "";
    byId("feedback").textContent = "Evidence integrity could not be confirmed. Verification is unavailable.";
    byId("check").disabled = false;
  }
});

byId("review-stage").addEventListener("submit", (event) => {
  event.preventDefault();
  if (digest !== expectedDigest || !byId("reviewed").checked) return;

  const report = [
    "# MORN1NGST4R sample report",
    "",
    "Fictional lab walkthrough. This document contains sample data.",
    "",
    "## Confirmed in this demo",
    "",
    "### LAB-01 — Inventory visibility",
    "",
    "A human reviewer in this walkthrough confirmed the fictional observation against the lab policy.",
    "",
    "Evidence SHA-256: `" + digest + "`",
    "",
    "```text",
    fixture,
    "```",
    "",
  ].join("\n");
  reportURL = URL.createObjectURL(new Blob([report], { type: "text/markdown;charset=utf-8" }));
  byId("report").textContent = report;
  byId("download").href = reportURL;
  byId("state").textContent = "Verified in demo";
  byId("feedback").textContent = "Demo verification recorded. Your report is ready.";
  byId("review-stage").hidden = true;
  byId("report-stage").hidden = false;
  showStep(2);
  byId("download").focus();
});

byId("restart").addEventListener("click", () => {
  URL.revokeObjectURL(reportURL);
  byId("download").removeAttribute("href");
  byId("report").textContent = "";
  byId("review-stage").reset();
  byId("report-stage").hidden = true;
  byId("state").textContent = "Candidate";
  byId("feedback").textContent = "";
  byId("evidence-stage").hidden = false;
  byId("check").disabled = false;
  byId("check").focus();
  digest = "";
  reportURL = undefined;
  showStep(0);
});
