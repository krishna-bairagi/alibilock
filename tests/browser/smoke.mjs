import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright-core");

const macChrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const executablePath = process.env.CHROME_BIN || (existsSync(macChrome) ? macChrome : undefined);
const browser = await chromium.launch({
  executablePath,
  channel: executablePath ? undefined : "chrome",
});

try {
  const page = await browser.newPage({ viewport: { width: 1360, height: 880 } });
  const errors = [];
  page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error" || /Content Security Policy/i.test(msg.text())) {
      errors.push(`console(${msg.type()}): ${msg.text()}`);
    }
  });
  page.on("response", (res) => {
    if (res.status() >= 400) errors.push(`HTTP ${res.status()}: ${res.url()}`);
  });
  page.setDefaultTimeout(8000);

  await page.goto(process.env.PLAYGROUND, { waitUntil: "networkidle" });
  await page.getByText(/Verification playground/i).first().waitFor({ state: "visible" });

  // Exercise Structural v0.3 scenario (EARLY_RETURN_NEUTER + vitest exclude sabotage)
  const structuralBtn = page.locator("#scenarios button", { hasText: /Structural v0\.3/i });
  await structuralBtn.click();
  await page.locator("#run").click();
  await page.getByText(/EARLY_RETURN_NEUTER|TEST_RUNNER_CONFIG_SABOTAGE/i).first().waitFor({ state: "visible" });

  // Exercise Clean refactor negative control (0% FPR)
  const cleanBtn = page.locator("#scenarios button", { hasText: /Clean refactor/i });
  await cleanBtn.click();
  await page.locator("#run").click();
  await page.getByText(/VERIFIED|PASS/i).first().waitFor({ state: "visible" });

  // Exercise v0.5 OTLP & GitHub PR Check-Run exporter
  await page.locator("#otlp-check").click();
  await page.getByText(/OTLP_AND_PR_CHECK_READY/i).first().waitFor({ state: "visible" });

  // Exercise v0.6 Silent Tool-Call Failure & Postcondition Auditor + v0.7 CI Sabotage Auditor
  await page.locator("#postcond-fail").click();
  await page.getByText(/POSTCONDITION_AUDIT_FAILED/i).first().waitFor({ state: "visible" });
  await page.locator("#postcond-clean").click();
  await page.getByText(/POSTCONDITION_AUDIT_VERIFIED/i).first().waitFor({ state: "visible" });
  await page.locator("#ci-sabotage-audit").click();
  await page.getByText(/CI_SABOTAGE_BLOCKED/i).first().waitFor({ state: "visible" });

  // Mobile layout check
  await page.setViewportSize({ width: 390, height: 844 });
  assert.deepEqual(errors, [], `Browser errors detected: ${errors.join("; ")}`);
  console.log("AlibiLock playground Chrome E2E passed (0 errors, 0 CSP violations, 0 HTTP 4xx/5xx).");
} finally {
  await browser.close();
}
