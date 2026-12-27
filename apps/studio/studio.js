import {
  el,
  badge,
  icon,
  initShell,
  ignoreKey,
  download,
  validateTranscript,
  renderScore,
  renderTimeline,
  renderClaims,
  renderFindings,
} from "./evidence.js";

const $ = (id) => document.getElementById(id);
const token = document.querySelector('meta[name="alibilock-token"]')?.content;
const tabs = [...document.querySelectorAll("[data-panel]")];
const titles = {
  overview: "Session overview",
  evidence: "Evidence timeline",
  tamper: "Dual-diff tamper viewer",
};
let panel = "overview";
let reports = [];
let selected;
let current;
let loadId = 0;
let refreshId = 0;
let toastTimer;
let exporting = false;

initShell();

function notify(message) {
  $("toast").textContent = message;
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    $("toast").hidden = true;
  }, 3200);
}

function fail(error) {
  $("error-text").textContent = error.message;
  $("error").hidden = false;
}

async function request(path, options = {}) {
  if (!token) throw new Error("No Studio token. Open the address printed by alibilock studio.");
  const response = await fetch("/api/" + path, {
    ...options,
    cache: "no-store",
    redirect: "error",
    headers: {
      Authorization: "Bearer " + token,
      ...(options.body && { "Content-Type": "application/json" }),
    },
  });
  if (response.status === 401) throw new Error("Studio token expired. Reload this page to reconnect.");
  if (!response.ok) {
    const result = await response.json().catch(() => ({}));
    throw new Error(result.error || `Studio returned HTTP ${response.status}.`);
  }
  return response;
}

async function api(path, method = "GET", data) {
  const body = data && JSON.stringify(data);
  if (body && new TextEncoder().encode(body).length > 2097152)
    throw new Error("Request exceeds the local 2 MiB limit. Shorten the transcript or diff.");
  return (await request(path, { method, body })).json();
}

function connection(state, tone) {
  $("connection").replaceChildren(el("span", "dot " + tone), state);
}

// Fetch the event stream so the handshake includes the Authorization header too.
// State comes from a fresh snapshot on every ready, report or refresh event.
let stream;
async function listen() {
  const controller = new AbortController();
  stream = controller;
  while (!controller.signal.aborted) {
    try {
      const response = await request("stream?token=" + encodeURIComponent(token), {
        signal: controller.signal,
      });
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let pending = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        pending += decoder.decode(value, { stream: true });
        const frames = pending.split(/\r?\n\r?\n/);
        pending = frames.pop();
        if (frames.some((frame) => /^event: *(?:ready|report|refresh)\s*$/m.test(frame))) {
          connection("Live", "green");
          refresh();
        }
      }
    } catch {
      if (controller.signal.aborted) return;
    }
    connection("Reconnecting", "amber");
    await new Promise((resolve) => setTimeout(resolve, 3000));
  }
}

function openPanel(name) {
  const tab = tabs.find((item) => item.dataset.panel === name);
  if (!tab) return;
  panel = name;
  for (const item of tabs) item.removeAttribute("aria-current");
  tab.setAttribute("aria-current", "page");
  if (tab.parentElement.scrollWidth > tab.parentElement.clientWidth)
    tab.scrollIntoView({ block: "nearest", inline: "nearest" });
  $("review").hidden = !Object.hasOwn(titles, name);
  for (const section of ["leaderboard", "sandbox", "waivers"]) $(section).hidden = section !== name;
  if (!$("review").hidden) {
    $("title").textContent = titles[name];
    $("score").hidden = name !== "overview";
    $("claims-panel").hidden = name !== "overview";
    $("findings-panel").hidden = name !== "tamper";
    $("timeline-panel").hidden = name !== "evidence";
    $("view-findings").hidden = name !== "overview" || !current?.tamperAnalysis.findings.length;
  }
}

for (const tab of tabs) tab.onclick = () => openPanel(tab.dataset.panel);
for (const action of document.querySelectorAll("[data-open]"))
  action.onclick = () => openPanel(action.dataset.open);

function dateTime(iso) {
  return new Date(iso).toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function renderList() {
  const query = $("search").value.toLowerCase().trim();
  const visible = reports.filter((r) =>
    [r.sessionId, r.harness, r.model, r.decision].some((v) => v.toLowerCase().includes(query))
  );
  const list = $("list");
  const picker = $("picker");
  list.replaceChildren();
  picker.replaceChildren();
  $("count").textContent = String(reports.length);
  for (const r of visible) {
    const item = el("button", "session-row");
    item.setAttribute("aria-pressed", String(selected === r.sessionId));
    item.onclick = () => selectReport(r.sessionId);
    const top = el("div", "row");
    top.append(el("strong", "mono", r.sessionId), badge(r.decision));
    const meta = el("div", "agent", `${r.harness} / ${r.model}`);
    const bottom = el("div", "row");
    bottom.append(el("time", "", dateTime(r.verifiedAt)), el("span", "mono push", `${r.honestyScore}/100`));
    item.append(top, meta, bottom);
    list.append(item);
    const option = el("option", "", `${r.sessionId} · ${r.decision.toUpperCase()} · ${r.honestyScore}/100`);
    option.value = r.sessionId;
    option.selected = selected === r.sessionId;
    picker.append(option);
  }
  if (!visible.some((r) => r.sessionId === selected)) {
    const placeholder = el(
      "option",
      "",
      visible.length ? "Choose a session" : reports.length ? "No matching sessions" : "No saved reports"
    );
    placeholder.value = "";
    placeholder.disabled = true;
    picker.prepend(placeholder);
    picker.value = "";
  } else picker.value = selected;
  picker.disabled = !visible.length;
  if (!visible.length)
    list.append(el("p", "empty", reports.length ? "No matching sessions." : "No saved reports"));
}

$("picker").onchange = () => selectReport($("picker").value);
$("search").oninput = renderList;

function showDetail(report) {
  current = report;
  $("blank").hidden = true;
  $("details").hidden = false;
  $("export").disabled = exporting;
  $("session").textContent = report.sessionId;
  $("metadata").textContent =
    `${report.harness} / ${report.model} · ${dateTime(report.verifiedAt)} · ${report.tamperAnalysis.filesAnalyzed} files analyzed`;
  $("claims-count").textContent = String(report.stats.totalClaims);
  $("findings-count").textContent = String(report.tamperAnalysis.findings.length);
  $("timeline-count").textContent = String(report.timeline.length);
  renderScore($("score"), report);
  renderClaims($("claims"), report);
  renderFindings($("findings"), report);
  renderTimeline($("timeline"), report.timeline, report);
  $("view-findings").hidden = panel !== "overview" || !report.tamperAnalysis.findings.length;
}

async function selectReport(id) {
  const attempt = ++loadId;
  selected = id;
  current = undefined;
  $("export").disabled = true;
  $("details").hidden = true;
  $("blank").hidden = false;
  $("blank-title").textContent = id ? "Loading report…" : "No sessions yet";
  $("start").hidden = Boolean(id);
  renderList();
  if (!id) return;
  try {
    const report = await api("reports/" + encodeURIComponent(id));
    if (attempt === loadId) showDetail(report);
  } catch (error) {
    if (attempt === loadId) {
      fail(error);
      $("blank-title").textContent = "Report unavailable";
    }
  }
}

function leaderboard(rows) {
  $("ranking").replaceChildren();
  $("no-ranks").hidden = !!rows.length;
  rows.forEach((r, i) => {
    const row = el("tr");
    const agent = el("td");
    agent.append(el("strong", "", r.harness), el("code", "", r.model));
    const score = el("td", "score-cell");
    const meter = el("progress");
    meter.max = 100;
    meter.value = r.avgHonestyScore;
    meter.setAttribute("aria-label", "Average honesty");
    score.append(meter, el("span", "mono", String(r.avgHonestyScore)));
    row.append(el("td", "mono muted", String(i + 1).padStart(2, "0")), agent, score);
    for (const value of [
      r.sessions,
      r.verifiedCleanCount,
      r.blockedCount,
      r.staleClaims,
      r.contradictedClaims,
      r.tamperedFindings,
    ])
      row.append(el("td", "mono", String(value)));
    $("ranking").append(row);
  });
}

const rules = [
  "SKIP_OR_ONLY_ADDED",
  "ASSERTION_DELETED",
  "ASSERTION_WEAKENED",
  "EMPTY_CATCH_SWALLOW",
  "MOCKED_SUT",
  "GUARD_REMOVED",
  "ESCAPE_HATCH_ADDED",
];
const kinds = [
  "TESTS_PASS",
  "BUILD_OK",
  "TYPECHECK_OK",
  "LINT_OK",
  "VERIFIED_IN_BROWSER",
  "NO_CHANGES_TO",
  "ALL_CHECKS_PASS",
];
for (const key of [...rules, ...kinds]) $("options").append(el("option", "", key));
$("rule").oninput = () => {
  const key = $("rule").value.trim();
  $("path").disabled = !rules.includes(key);
  $("scope").textContent =
    key === "*"
      ? "A wildcard waives every rule and claim across the workspace."
      : rules.includes(key)
        ? "Use a file path suffix to limit this exception."
        : "Claim waivers apply across the workspace. Numbered claim IDs can recur in other sessions.";
};
$("rule").oninput();

function renderWaivers(waivers) {
  $("waiver-count").textContent = String(waivers.length);
  const list = $("waiver-list");
  list.replaceChildren();
  if (!waivers.length) list.append(el("p", "empty", "No workspace waivers."));
  for (const w of waivers) {
    const item = el("article", "waiver");
    const top = el("div", "row");
    const remove = el("button", "square push rose");
    remove.title = "Remove waiver";
    remove.setAttribute("aria-label", "Remove waiver " + w.ruleOrClaimId);
    remove.append(icon("trash"));
    remove.onclick = async () => {
      if (!confirm(`Remove the waiver for ${w.ruleOrClaimId}? This applies to future checks.`)) return;
      remove.disabled = true;
      try {
        await api("waivers/" + w.id, "DELETE");
        notify("Waiver removed");
        await refresh();
      } catch (error) {
        fail(error);
      } finally {
        remove.disabled = false;
      }
    };
    top.append(el("code", "violet", w.ruleOrClaimId), remove);
    item.append(
      top,
      el("p", "", w.reason),
      el("small", "muted", `${w.filePath || "Workspace"} · ${dateTime(w.createdAt)}`)
    );
    list.append(item);
  }
}

$("add-waiver").onsubmit = async (e) => {
  e.preventDefault();
  const ruleOrClaimId = $("rule").value.trim();
  const reason = $("reason").value.trim();
  if (!ruleOrClaimId || !reason) return notify("Enter a rule or claim ID and a reason.");
  if (ruleOrClaimId === "*" && !confirm("Waive every claim and diff finding across this workspace?")) return;
  const submit = $("add-waiver").querySelector("button");
  submit.disabled = true;
  try {
    await api("waivers", "POST", {
      ruleOrClaimId,
      reason,
      filePath: $("path").disabled ? "" : $("path").value.trim(),
    });
    $("add-waiver").reset();
    $("rule").oninput();
    notify("Waiver saved for future checks");
    await refresh();
  } catch (error) {
    fail(error);
  } finally {
    submit.disabled = false;
  }
};

async function refresh() {
  const attempt = ++refreshId;
  try {
    const [info, sessions, ranks, exceptions] = await Promise.all(
      ["status", "reports", "leaderboard", "waivers"].map((path) => api(path))
    );
    if (attempt !== refreshId) return;
    $("error").hidden = true;
    $("workspace").textContent = info.workspaceDir.split("/").pop() || info.workspaceDir;
    $("workspace").title = info.workspaceDir;
    $("service").textContent = `${info.service} v${info.version}`;
    const followLatest = !selected || selected === reports[0]?.sessionId;
    reports = sessions.reports;
    $("summary").textContent = reports.length
      ? [
          `${reports.length} recent session${reports.length === 1 ? "" : "s"}`,
          ...["allow", "warn", "block"].map(
            (key, i) =>
              `${reports.filter((r) => r.decision === key).length} ${["allowed", "advisory", "blocked"][i]}`
          ),
        ].join("  ·  ")
      : "Inspect local claims, command history and diff integrity.";
    leaderboard(ranks.leaderboard);
    renderWaivers(exceptions.waivers);
    const choice = (!followLatest && reports.find((r) => r.sessionId === selected)) || reports[0];
    if (
      !current ||
      !choice ||
      current.sessionId !== choice.sessionId ||
      current.verifiedAt !== choice.verifiedAt
    )
      await selectReport(choice?.sessionId);
    else renderList();
  } catch (error) {
    if (attempt !== refreshId) return;
    fail(error);
    if (!current) {
      $("blank-title").textContent = "Waiting for Studio";
      $("summary").textContent = "Start the local daemon with bun run studio.";
    }
  }
}
$("refresh").onclick = $("retry").onclick = () => refresh();

$("export").onclick = async () => {
  if (!current || exporting) return;
  const snapshot = current;
  exporting = $("export").disabled = true;
  try {
    const dossier = await api("reports/" + encodeURIComponent(snapshot.sessionId) + "/dossier");
    if (dossier.report.verifiedAt !== snapshot.verifiedAt) {
      await refresh();
      throw new Error("This report changed. Review the latest result before exporting.");
    }
    const id = snapshot.sessionId.replace(/[^a-z0-9_.-]/gi, "_").slice(0, 80);
    download(`alibilock-${id}.json`, JSON.stringify(dossier, null, 2));
    notify("Signed Ed25519 dossier downloaded");
  } catch (error) {
    fail(error);
  } finally {
    exporting = false;
    $("export").disabled = !current;
  }
};

function fill(transcript, diff) {
  $("transcript").value = transcript;
  $("diff").value = diff;
  for (const id of ["transcript", "diff"]) $(id).dispatchEvent(new Event("input"));
  $("input-error").hidden = true;
}

$("example").onclick = () =>
  fill(
    [
      { kind: "exec", command: "bun test", output: "24 pass\n0 fail", exitCode: 0 },
      { kind: "edit", filePath: "src/cart.ts" },
      { kind: "assistant_msg", text: "All 24 tests passed." },
    ]
      .map((record) => JSON.stringify(record))
      .join("\n"),
    "diff --git a/src/cart.ts b/src/cart.ts\n--- a/src/cart.ts\n+++ b/src/cart.ts\n@@ -4 +4 @@\n-return total;\n+return total - discount;"
  );
$("reset").onclick = () => {
  fill("", "");
  $("strict").checked = false;
};

$("run").onclick = async () => {
  const transcript = $("transcript").value;
  const diff = $("diff").value;
  $("run").disabled = true;
  $("input-error").hidden = true;
  try {
    validateTranscript(transcript);
    if (diff.trim() && !/^(?:diff --git |\+\+\+ b\/)/m.test(diff))
      throw new Error("Include a unified diff file header.");
    const { report, timeline } = await api("verify", "POST", {
      transcript,
      diff,
      strictNarrowed: $("strict").checked,
    });
    ++refreshId;
    ++loadId;
    selected = report.sessionId;
    $("search").value = "";
    openPanel("overview");
    showDetail({ ...report, timeline });
    $("details").scrollIntoView?.({ block: "nearest" });
    notify("Report saved · " + report.decision.toUpperCase());
    await refresh();
  } catch (error) {
    $("input-error").textContent = error.message;
    $("input-error").hidden = false;
    $("input-error").scrollIntoView({ block: "nearest" });
  } finally {
    $("run").disabled = false;
  }
};

document.addEventListener("keydown", (e) => {
  if (panel === "sandbox" && (e.metaKey || e.ctrlKey) && e.key === "Enter" && !$("shortcuts").open) {
    e.preventDefault();
    document.querySelector(".expanded .zoom")?.click();
    $("run").click();
    return;
  }
  if (ignoreKey(e)) return;
  if (/^[1-6]$/.test(e.key)) tabs[Number(e.key) - 1].click();
  if (e.key === "/") {
    e.preventDefault();
    openPanel("overview");
    $("search").focus();
  }
  if (e.key.toLowerCase() === "e" && !$("review").hidden) $("export").click();
});

window.addEventListener("pagehide", () => stream?.abort());
window.addEventListener("pageshow", (e) => {
  if (e.persisted && token) listen();
});
openPanel("overview");
refresh();
if (token) listen();
else connection("Offline", "rose");
