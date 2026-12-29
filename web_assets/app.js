"use strict";

const $ = (id) => document.getElementById(id);
let csrfToken = "";
let lastPhase = "";

function field(label, key, placeholder, type = "text") {
  const wrapper = document.createElement("label");
  wrapper.textContent = label;
  const input = document.createElement("input");
  input.type = type;
  input.placeholder = placeholder;
  input.maxLength = key === "url" ? 2048 : 300;
  input.dataset.key = key;
  wrapper.append(input);
  return wrapper;
}

function addUrlRow() {
  const row = document.createElement("div");
  row.className = "url-row";
  row.append(
    field("Direct URL", "url", "https://example.org/permitted-list.txt", "url"),
    field("Licence / terms", "license", "e.g. CC0-1.0"),
    field("Allowed use", "allowed_use", "Your permitted use"),
    field("Licence URL", "license_url", "https://example.org/terms", "url"),
    field("Expected SHA-256 (optional)", "sha256", "64 hex characters")
  );
  const remove = document.createElement("button");
  remove.type = "button";
  remove.className = "quiet";
  remove.textContent = "Remove URL";
  remove.addEventListener("click", () => row.remove());
  row.append(remove);
  $("url-rows").append(row);
}

function setStatus(phase, message) {
  $("phase").textContent = phase === "failed" ? "Could not complete the run" : phase.replaceAll("-", " ");
  $("status").textContent = message || "";
  $("progress-panel").classList.toggle("busy", ["uploading", "analyzing", "processing"].includes(phase));
  $("progress-panel").classList.toggle("error", phase === "failed");
  $("analyze").disabled = ["uploading", "analyzing", "processing"].includes(phase);
  $("export").disabled = ["uploading", "analyzing", "processing"].includes(phase);
}

function metric(label, number) {
  const card = document.createElement("div");
  card.className = "metric";
  const value = document.createElement("strong");
  value.textContent = String(number ?? 0);
  const caption = document.createElement("small");
  caption.textContent = label;
  card.append(value, caption);
  return card;
}

function showFindings(id, items, extraKey) {
  const list = $(id);
  list.replaceChildren();
  if (!items?.length) {
    const empty = document.createElement("li");
    empty.textContent = "None found";
    list.append(empty);
    return;
  }
  for (const item of items.slice(0, 100)) {
    const line = document.createElement("li");
    const title = document.createElement("strong");
    title.textContent = item.entry + (extraKey ? ` → ${item[extraKey]}` : "");
    const detail = document.createElement("small");
    detail.textContent = (item.occurrences || []).map((entry) => `${entry.source}:${entry.line}`).join(" · ");
    line.append(title, detail);
    list.append(line);
  }
}

function showAnalysis(report) {
  if (!report) return;
  $("analysis-panel").hidden = false;
  $("export-panel").hidden = false;
  const counts = report.counts || {};
  $("metrics").replaceChildren(
    metric("Unique entries", counts.unique_entries),
    metric("Exact repeats", counts.exact_duplicates),
    metric("Covered IPs", counts.covered_ips),
    metric("Nested ranges", counts.nested_ranges)
  );
  $("provenance").textContent = "Sources: " + (report.sources || []).map((source) =>
    `${source.location}${source.license ? ` (${source.license})` : ""}`
  ).join(" · ");
  showFindings("exact-list", report.exact_duplicates);
  showFindings("covered-list", report.covered_ips, "covering_range");
  showFindings("nested-list", report.nested_ranges, "parent_range");
}

async function state() {
  try {
    const response = await fetch("/api/state", {cache: "no-store"});
    if (!response.ok) throw new Error("Could not read local server state");
    const data = await response.json();
    csrfToken = data.csrf_token;
    setStatus(data.phase, data.error || data.message);
    if (data.analysis) showAnalysis(data.analysis);
    if (data.phase === "ready" && data.result) {
      $("downloads").hidden = false;
      $("result-summary").textContent = `${data.result.counts.output_entries} entries in the selected export. ${data.result.warnings.join(" ")}`;
    } else if (data.phase !== "ready") {
      $("downloads").hidden = true;
    }
    lastPhase = data.phase;
  } catch (error) {
    setStatus("failed", error.message);
  }
}

async function post(path, body, contentType) {
  const headers = {"X-CSRF-Token": csrfToken};
  if (contentType) headers["Content-Type"] = contentType;
  const response = await fetch(path, {method: "POST", headers, body});
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "The local server rejected this request");
  await state();
}

function sourceUrls() {
  return [...document.querySelectorAll(".url-row")].map((row) => {
    const url = {};
    for (const input of row.querySelectorAll("input")) url[input.dataset.key] = input.value.trim();
    return url;
  }).filter((item) => item.url);
}

$("add-url").addEventListener("click", addUrlRow);
$("analyze").addEventListener("click", async () => {
  if (!$("permission").checked) return setStatus("failed", "Confirm permission to use every source first.");
  const form = new FormData();
  for (const file of $("files").files) form.append("files", file);
  form.append("options", JSON.stringify({
    permission_confirmed: true,
    upload_license: $("upload-license").value,
    upload_allowed_use: $("upload-use").value,
    urls: sourceUrls()
  }));
  setStatus("uploading", "Uploading locally and checking the sources…");
  $("analysis-panel").hidden = true;
  $("export-panel").hidden = true;
  $("downloads").hidden = true;
  try { await post("/api/analyze", form); }
  catch (error) { setStatus("failed", error.message); }
});

document.querySelectorAll('input[name="mode"]').forEach((input) => input.addEventListener("change", () => {
  $("range-warning").hidden = input.value !== "remove_ranges" || !input.checked;
  $("ack-range").checked = false;
}));

$("export").addEventListener("click", async () => {
  const selected = document.querySelector('input[name="mode"]:checked');
  if (!selected) return setStatus("failed", "Choose a processing mode explicitly.");
  if (selected.value === "remove_ranges" && !$("ack-range").checked) {
    return setStatus("failed", "Confirm the possible loss of coverage before removing ranges.");
  }
  setStatus("processing", "Creating the selected export…");
  try {
    await post("/api/process", JSON.stringify({
      mode: selected.value,
      output_format: $("output-format").value,
      acknowledge_range_loss: $("ack-range").checked
    }), "application/json");
  } catch (error) { setStatus("failed", error.message); }
});

addUrlRow();
state();
setInterval(() => { if (["uploading", "analyzing", "processing"].includes(lastPhase)) state(); }, 650);
