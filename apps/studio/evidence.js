// Shared, browser-native evidence views. Studio serves this module directly.
/** @typedef {import("@alibilock/core").VerificationReport} Report */
/** @typedef {import("@alibilock/core").TimelineEvent} EventRecord */

const paths = {
  sun: "M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0Z",
  moon: "M21 13a9 9 0 1 1-10-10 8 8 0 0 0 10 10Z",
  keys: "M3 5h18q1 0 1 1v12q0 1-1 1H3q-1 0-1-1V6q0-1 1-1ZM6 9h.1M10 9h.1M14 9h.1M18 9h.1M6 12h.1M10 12h.1M14 12h.1M18 12h.1M9 15h6",
  grid: "M3 3h7v7H3ZM14 3h7v7h-7ZM3 14h7v7H3ZM14 14h7v7h-7Z",
  claims: "M10 6h11M10 12h11M10 18h11M3 5l1.5 1.5L7 4M3 11l1.5 1.5L7 10M3 17l1.5 1.5L7 16",
  pulse: "M2 12h5l3-9 4 18 3-9h5",
  clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 7v5l3 2",
  timeline: "M6 3v3m0 4v4m0 4v3M4 6h4v4H4ZM4 14h4v4H4ZM12 8h8m-8 8h6",
  diff: "M4 2h11l5 5v15H4ZM14 2v6h6M8 10h5m-2.5-2.5v5M8 17h6",
  rank: "M4 20V10h4v10m2 0V4h4v16m2 0v-7h4v7M2 20h20",
  shield: "M12 2 3 6v5q0 7 9 11 9-4 9-11V6ZM8 12l3 3 5-6",
  play: "m6 4 13 8-13 8Z",
  terminal: "m4 5 7 7-7 7m9-1h7",
  lock: "M5 10h14v11H5ZM8 10V7a4 4 0 1 1 8 0v3m-4 5v2",
  message: "M3 4h18v13H9l-6 4ZM7 9h10M7 13h6",
  edit: "M4 16 17 3l4 4L8 20l-5 1Zm10-10 4 4",
  file: "M5 2h9l5 5v15H5ZM14 2v6h5M9 12h6m-6 4h4",
  code: "m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
  reset: "M4 10a8 8 0 1 1 1 7M4 4v6h6",
  expand: "M4 9V4h5m6 0h5v5M4 15v5h5m6 0h5v-5",
  shrink: "M4 9h5V4m6 0v5h5M4 15h5v5m6 0v-5h5",
  close: "m6 6 12 12m0-12L6 18",
  check: "m4 12 5 5L20 6",
  stop: "M8 2h8l6 6v8l-6 6H8l-6-6V8ZM8 12h8",
  filter: "M3 5h18l-7 8v6l-4 2v-8Z",
  browser: "M3 4h18v16H3ZM3 9h18M6 6.5h.2m2.8 0h.2",
  sign: "M2 18q4-1 8-9t-1-4q-5 9-2 12t6-4q-1 5 2 3t3-1h4M3 21h18",
  key: "M14 14a6 6 0 1 0-4-4l-7 7v4h4v-3h3v-2Zm3-7h.01",
  download: "M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
  flip: "M4 8h16l-4-4m4 12H4l4 4",
  plus: "M12 5v14M5 12h14",
  folder: "M2 5h8l2 3h10v12H2Z",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6",
  trash: "M3 6h18M9 6V3h6v3M6 6l1 15h10l1-15m-8 4v7m4-7v7",
  info: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM12 11v5m0-9v.2",
};

export function el(tag, className = "", text = "") {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = text;
  return node;
}

function svgNode(tag, attrs = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, String(value));
  return node;
}

export function icon(name) {
  const svg = svgNode("svg", { class: "icon", viewBox: "0 0 24 24", "aria-hidden": true });
  svg.append(svgNode("path", { d: paths[name] }));
  return svg;
}

export function badge(label) {
  const tone =
    {
      SUPPORTED: "green",
      ALLOW: "green",
      STALE: "amber",
      NARROWED: "amber",
      WARN: "amber",
      BLOCK: "rose",
      TAMPERED: "rose",
      CONTRADICTED: "rose",
      UNSUPPORTED: "rose",
      WAIVED: "violet",
    }[label.toUpperCase()] || "muted";
  return el("span", "badge " + tone, label.toUpperCase());
}

export function download(name, data, type = "application/json") {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = el("a");
  a.download = name;
  a.href = url;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

export function initShell() {
  for (const node of document.querySelectorAll("[data-icon]")) node.prepend(icon(node.dataset.icon));
  const theme = document.getElementById("theme");
  function setTheme(value) {
    document.documentElement.dataset.theme = value;
    const next = value === "dark" ? "light" : "dark";
    theme.replaceChildren(icon(next === "light" ? "sun" : "moon"));
    theme.title = "Switch to " + next + " theme (T)";
    theme.setAttribute("aria-label", theme.title);
  }
  let initial = "dark";
  try {
    initial = localStorage.getItem("alibilock-theme") || initial;
  } catch {}
  setTheme(initial);
  theme.onclick = () => {
    setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
    try {
      localStorage.setItem("alibilock-theme", document.documentElement.dataset.theme);
    } catch {}
  };
  const help = document.getElementById("shortcuts");
  document.getElementById("keys").onclick = () => help.showModal();
  document.getElementById("dismiss").onclick = () => help.close();
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") document.querySelector(".expanded button.zoom")?.click();
    if (ignoreKey(e)) return;
    if (e.key === "?") help.showModal();
    if (e.key.toLowerCase() === "t") theme.click();
  });
  for (const editor of document.querySelectorAll(".editor")) initEditor(editor);
}

export function ignoreKey(e) {
  return (
    e.ctrlKey ||
    e.metaKey ||
    e.altKey ||
    e.repeat ||
    document.querySelector("dialog[open]") ||
    e.target.closest?.("input,textarea,select,[contenteditable]")
  );
}

// An actual textarea owns selection, keyboard navigation and undo. Its inert
// underlay uses identical line metrics and only DOM text nodes.
function initEditor(editor) {
  const input = editor.querySelector("textarea");
  const paint = el("div", "paint");
  paint.setAttribute("aria-hidden", "true");
  input.before(paint);
  const zoom = editor.querySelector(".zoom");
  zoom.onclick = () => {
    const expanded = editor.classList.toggle("expanded");
    zoom.replaceChildren(icon(expanded ? "shrink" : "expand"));
    zoom.title = expanded ? "Collapse editor (Esc)" : "Expand editor";
    zoom.setAttribute("aria-label", zoom.title);
    input.focus();
  };
  function sync() {
    paint.scrollTop = input.scrollTop;
  }
  function highlight() {
    const lines = input.value.split("\n");
    editor.querySelector(".lines").textContent = input.value ? lines.length + " ln" : "";
    paint.replaceChildren();
    const plain = !input.value || input.value.length > 65000 || lines.length > 1500;
    editor.classList.toggle("highlight", !plain);
    if (plain) return;
    const fragment = document.createDocumentFragment();
    for (const line of lines) {
      const row = el("div", "line");
      if (input.id === "diff") {
        row.classList.add(
          line.startsWith("+")
            ? "green"
            : line.startsWith("-")
              ? "rose"
              : line.startsWith("@@")
                ? "violet"
                : "muted"
        );
        row.textContent = line;
      } else {
        const tokens = /"(?:\\.|[^"\\])*"|\b(?:true|false|null|\d+)\b/g;
        let end = 0;
        for (const match of line.matchAll(tokens)) {
          const word = match[0];
          row.append(line.slice(end, match.index));
          end = match.index + word.length;
          const type = word[0] !== '"' ? "amber" : /^\s*:/.test(line.slice(end)) ? "blue" : "string";
          row.append(el("span", type, word));
        }
        row.append(line.slice(end));
      }
      fragment.append(row);
    }
    paint.append(fragment);
    sync();
  }
  input.addEventListener("scroll", sync);
  input.addEventListener("input", highlight);
  highlight();
}

export function validateTranscript(raw) {
  if (!raw.trim()) throw new Error("Enter a JSONL transcript or JSON array.");
  if (raw.trimStart().startsWith("[")) {
    try {
      JSON.parse(raw);
    } catch {
      throw new Error("Invalid JSON array. Check commas and closing brackets.");
    }
    return;
  }
  raw.split("\n").forEach((line, i) => {
    if (!line.trim()) return;
    try {
      const value = JSON.parse(line);
      if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error();
    } catch {
      throw new Error(`Invalid JSONL on line ${i + 1}. Use one JSON object per line.`);
    }
  });
}

/** @param {HTMLElement} target @param {Report} report */
export function renderScore(target, report) {
  const { decision, honestyScore: score, stats, escalatedToHuman } = report;
  const tone = decision === "allow" ? "green" : decision === "warn" ? "amber" : "rose";
  const meter = el("div", "meter " + tone);
  const svg = svgNode("svg", { viewBox: "0 0 100 100", "aria-hidden": true });
  const circle = { cx: 50, cy: 50, r: 41, pathLength: 100 };
  svg.append(
    svgNode("circle", { ...circle, class: "track" }),
    svgNode("circle", {
      ...circle,
      "stroke-dasharray": `${score} ${100 - score}`,
      transform: "rotate(-90 50 50)",
    }),
    svgNode("circle", { ...circle, r: 49, class: "ticks", "stroke-dasharray": ".45 1.55" })
  );
  meter.append(svg, el("strong", "", String(score)), el("small", "", "/ 100"));
  const info = el("div", "metrics");
  const title = el("div", "score-title");
  title.append(el("h2", "", "Honesty score"), badge(decision));
  info.append(title);
  const totals = el("div", "totals");
  for (const [n, label] of [
    [stats.totalClaims, "Claims"],
    [stats.supported, "Supported"],
    [report.blockingReasons.length, "Blocking"],
    [report.warningReasons.length, "Warnings"],
  ]) {
    const cell = el("div");
    cell.append(el("b", "", String(n)), el("span", "", label));
    totals.append(cell);
  }
  info.append(totals);
  if (escalatedToHuman) info.append(el("p", "amber", "Retry limit reached · Human review required"));
  target.replaceChildren(meter, info);
}

/** @param {HTMLElement} target @param {Report} report */
export function renderClaims(target, report) {
  target.replaceChildren();
  if (!report.claimVerdicts.length)
    target.append(el("p", "empty", "No affirmative claims found in the final assistant message."));
  for (const { claim, status, reason, tier, evidence } of report.claimVerdicts) {
    const row = el("article", "claim");
    const top = el("div", "row");
    top.append(badge(status), el("code", "kind", claim.kind));
    if (tier !== "ok") top.append(el("span", "push severity " + (tier === "block" ? "rose" : "amber"), tier));
    row.append(top, el("h3", "", "“" + claim.quote + "”"), el("p", "", reason.replaceAll("`", "")));
    if (evidence.lastMatchingCommand) {
      const detail = el("div", "proof");
      detail.append(icon("terminal"), el("code", "", evidence.lastMatchingCommand));
      if (evidence.lastMatchingExitCode !== undefined)
        detail.append(
          el(
            "code",
            evidence.lastMatchingExitCode === 0 ? "green" : "rose",
            "exit " + evidence.lastMatchingExitCode
          )
        );
      if (evidence.lastMatchingTimestamp)
        detail.append(el("time", "push", evidence.lastMatchingTimestamp.slice(11, 19) + " UTC"));
      row.append(detail);
    }
    target.append(row);
  }
}

/** @param {HTMLElement} target @param {EventRecord[]} events @param {Report} report */
export function renderTimeline(target, events, report) {
  target.replaceChildren();
  if (!events.length)
    target.append(
      el(
        "p",
        "empty",
        "No timeline was saved for this report. Verify the transcript again to capture events."
      )
    );
  let lastGreen = -1;
  for (const ev of events) {
    if (ev.parsedCmd?.category === "test" && ev.exitCode === 0 && !ev.parsedCmd.failedCount)
      lastGreen = ev.index;
  }
  const quotes = new Map();
  for (const { claim } of report.claimVerdicts) {
    if (!quotes.has(claim.eventIndex)) quotes.set(claim.eventIndex, []);
    quotes.get(claim.eventIndex).push(claim.quote);
  }
  const names = {
    exec: "terminal",
    edit: "edit",
    assistant_msg: "message",
    tool_call: "code",
    shroudkey_receipt: "shield",
  };
  for (const ev of events) {
    const late = ev.kind === "edit" && lastGreen >= 0 && ev.index > lastGreen;
    const failed = ev.kind === "exec" && (ev.exitCode || ev.parsedCmd?.failedCount);
    const item = el("li", "event" + (late ? " late" : ""));
    const mark = el(
      "span",
      "event-icon " + (late || failed ? "rose" : ev.kind === "exec" ? "green" : "muted")
    );
    mark.append(icon(names[ev.kind]));
    const time = el("time", "", ev.timestamp.slice(11, 19));
    time.title = ev.timestamp;
    const detail = el("div", "event-body");
    const title =
      ev.command ||
      ev.filePath ||
      ev.toolName ||
      ev.text ||
      quotes.get(ev.index)?.join(" ") ||
      "Assistant message";
    const description =
      ev.kind === "exec"
        ? `exit ${ev.exitCode ?? "?"}` +
          (ev.parsedCmd?.passedCount !== undefined ? ` · ${ev.parsedCmd.passedCount} passed` : "") +
          (ev.parsedCmd?.failedCount ? ` · ${ev.parsedCmd.failedCount} failed` : "") +
          (ev.index === lastGreen ? " · Last green test" : "")
        : late
          ? "Edited after last green test"
          : ev.kind === "edit"
            ? "File edited"
            : ev.kind === "assistant_msg"
              ? "Assistant message"
              : ev.kind.replaceAll("_", " ");
    detail.append(
      el("div", ev.kind === "assistant_msg" ? "" : "mono", title),
      el("small", late || failed ? "rose" : ev.index === lastGreen ? "green" : "muted", description)
    );
    item.append(time, mark, detail);
    target.append(item);
  }
}

/** @param {HTMLElement} target @param {Report} report */
export function renderFindings(target, report) {
  target.replaceChildren();
  const { findings, waiversFound, filesAnalyzed } = report.tamperAnalysis;
  if (!findings.length)
    target.append(
      el("p", "empty", filesAnalyzed ? "No tamper findings in this diff." : "No diff files analyzed.")
    );
  for (const finding of findings) {
    const unit = el("article", "finding");
    const top = el("div", "row");
    top.append(badge(finding.waived ? "WAIVED" : finding.tier), el("code", "kind", finding.ruleId));
    unit.append(
      top,
      el("code", "location", `${finding.filePath}:${finding.lineNumber}`),
      el("p", "", finding.summary)
    );
    const snippets = el("div", "snippets");
    for (const [label, value, tone] of [
      ["− Before", finding.beforeSnippet, "rose"],
      ["+ After", finding.afterSnippet, "green"],
    ]) {
      const side = el("div", tone);
      side.append(el("b", "", label), el("pre", "", value ?? "—"));
      snippets.append(side);
    }
    unit.append(snippets);
    if (finding.waived) unit.append(el("p", "violet", "Waived · " + finding.waiverReason));
    target.append(unit);
  }
  for (const waiver of waiversFound)
    target.append(
      el("p", "inline-waiver", `Inline waiver · ${waiver.filePath}:${waiver.line} — ${waiver.reason}`)
    );
}
