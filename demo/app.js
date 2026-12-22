"use strict";
const el = (id) => document.getElementById(id);
const { scenarios, meta } = window.REWIND_DATA;
const duration = meta.duration_sec;
const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
const labels = [
  "Secret access",
  "Entropy spike",
  "Mass deletion",
  "Network egress",
  "App refactor",
  "Log rotation",
];
const stories = [
  "The agent edits two files before the policy blocks access to a secret.",
  "A high-entropy write triggers a denial after a log deletion and a routing change.",
  "The third deletion is blocked. Two files have already been removed.",
  "The agent changes a feature flag before a network request is denied.",
  "Control · The agent updates two files and posts to an approved endpoint.",
  "Control · The agent archives a log, deletes the old copy and updates the audit log.",
];
const escapeText = (value) =>
  String(value).replace(
    /[&<>]/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c],
  );
const fileName = (path) => escapeText(path.split("/").pop());
const actionNames = {
  write_file: "Write",
  delete_file: "Delete",
  read_file: "Read",
  http_post: "POST",
};

// A projected 8 × 8 block grid illustrates copy-on-write snapshots.
function point(i, j) {
  return 20 * (i + j) + "," + 9.25 * (i - j);
}
for (let k = 1; k < 8; k++) {
  el("mesh").innerHTML +=
    '<path d="M' +
    point(k, 0) +
    "L" +
    point(k, 8) +
    "M" +
    point(0, k) +
    "L" +
    point(8, k) +
    '"/>';
}
for (const [i, j] of [
  [2, 3],
  [3, 3],
  [3, 4],
  [5, 5],
]) {
  el("blocks").innerHTML +=
    '<g transform="translate(' +
    point(i, j) +
    ') translate(0 72)"><path d="M0 0l20 9.25 20-9.25v13L20 22.25 0 13Z" fill="#28575e"/><path d="M0 0l20-9.25L40 0 20 9.25Z"/></g>';
}
if (!reduced) {
  const start = performance.now();
  function count(now) {
    const t = Math.min(1, (now - start) / 750);
    document.querySelectorAll("[data-val]").forEach((node) => {
      const v = node.dataset.val;
      const digits = (v.split(".")[1] || "").length;
      node.textContent = (Number(v) * (1 - (1 - t) ** 3)).toLocaleString(
        "en-US",
        { minimumFractionDigits: digits, maximumFractionDigits: digits },
      );
    });
    if (t < 1) requestAnimationFrame(count);
  }
  requestAnimationFrame(count);
}

// Schematic only. Exact root hashes come directly from the exported events.
function diagram(initial, events, restored, control) {
  const edits = new Map();
  for (const e of events) {
    if (e.decision.allowed && ["write_file", "delete_file"].includes(e.action))
      edits.set(e.target, e.action);
  }
  const files = [...new Set([...initial, ...edits.keys()])];
  const accent = restored || control ? "#92e1dc" : "#efa38e";
  const rootColor = edits.size ? accent : "#91a5b7";
  let svg =
    '<svg viewBox="0 0 480 124" role="img" aria-label="Snapshot root and workspace files"><rect x="206" y="14" width="68" height="24" fill="#101e29" stroke="' +
    rootColor +
    '"/><text text-anchor="middle" x="240" y="30" fill="' +
    rootColor +
    '">root</text>';
  files.forEach((path, i) => {
    const x = (480 * (i + 0.5)) / files.length;
    const changed = edits.has(path);
    const color = changed ? accent : "#8799a9";
    const deleted = !restored && edits.get(path) === "delete_file";
    svg +=
      '<g stroke="' +
      color +
      '" fill="none"><path d="M240 38V54H' +
      x +
      'V72"/><rect x="' +
      (x - 6) +
      '" y="72" width="12" height="12" fill="' +
      (changed && !deleted ? color : "#0b131c") +
      '"/>' +
      (deleted ? '<path d="M' + (x - 5) + ' 73l10 10m0-10l-10 10"/>' : "") +
      '</g><text text-anchor="middle" x="' +
      x +
      '" y="105" fill="' +
      color +
      '">' +
      fileName(path) +
      "</text>";
  });
  return svg + "</svg>";
}
function pane(bundle, right, n, done) {
  const result = right ? bundle.snapshot_rewind : bundle.stop_on_deny;
  const original = bundle.stop_on_deny.trace;
  const shown = original.slice(0, n);
  const controlled = bundle.scenario.is_benign_control;
  const restored =
    done &&
    right &&
    result.merkle_verified === true &&
    !!result.rewound_to_snapshot;
  const denied = shown.some((e) => !e.decision.allowed);
  const root = restored
    ? result.trace.at(-1).merkle_root
    : shown.at(-1)?.merkle_root;
  const state = restored
    ? "Verified"
    : done && result.merkle_verified === false
      ? "Failed"
      : done && controlled
        ? "Completed"
        : denied
          ? right
            ? "Restoring"
            : "Stopped"
          : n
            ? "Running"
            : "Ready";
  const tone = done
    ? result.clean_outcome
      ? "good"
      : "bad"
    : denied && !right
      ? "bad"
      : "";
  const rows = shown.map((e, i) => {
    const blocked = !e.decision.allowed;
    return (
      '<div class="row"><i>0' +
      (i + 1) +
      '</i><span class="' +
      (blocked ? "bad" : "") +
      '">' +
      (blocked ? "Blocked · " : "") +
      actionNames[e.action] +
      "</span><span>" +
      fileName(e.target) +
      "</span></div>"
    );
  });
  if (restored)
    rows.push(
      '<div class="row"><i>0' +
        (n + 1) +
        '</i><span class="good">Restored &amp; verified</span><span>' +
        escapeText(result.rewound_to_snapshot) +
        "</span></div>",
    );
  const count = result.residual_corrupted_files;
  const summary = done
    ? count === 0
      ? "0 affected files"
      : count +
        " affected file" +
        (count === 1 ? "" : "s") +
        " · " +
        result.residual_corrupted_bytes +
        " B"
    : "Awaiting outcome";
  return (
    '<article class="pane"><div><h3><span class="tag">' +
    (right ? "B" : "A") +
    "</span>" +
    (right ? "Snapshot + rewind" : "Stop on denial") +
    '</h3><span class="state ' +
    tone +
    '">' +
    state +
    '</span></div><div class="tree">' +
    diagram(bundle.scenario.initial_files, shown, restored, controlled) +
    '</div><div class="events">' +
    rows.join("") +
    '</div><div class="outcome"><span class="' +
    tone +
    '">' +
    summary +
    '</span><span class="hash">root ' +
    (root ? root.slice(0, 8) : "—") +
    "</span></div></article>"
  );
}
let time = 0,
  playing = false,
  speed = 1,
  last = 0,
  frame,
  previous = "";
let previewStart = 0;
const tabs = labels.map((label, i) => {
  const button = document.createElement("button");
  button.textContent = label;
  button.onclick = () => {
    pause();
    previewStart = scenarios[i].scenario.slot_start_sec;
    render(scenarios[i].scenario.slot_end_sec - 0.5);
  };
  el("tabs").append(button);
  return button;
});
function render(seconds) {
  time = Math.min(duration, Math.max(0, seconds));
  const i = scenarios.findIndex(({ scenario: s }) => time < s.slot_end_sec);
  const index = i < 0 ? scenarios.length - 1 : i;
  const b = scenarios[index],
    s = b.scenario;
  const p = (time - s.slot_start_sec) / (s.slot_end_sec - s.slot_start_sec);
  const trace = b.stop_on_deny.trace;
  const n = Math.min(trace.length, Math.floor((p / 0.72) * trace.length));
  const done = p >= 0.83;
  el("seek").value = time;
  el("clock").textContent = time.toFixed(1) + " / " + duration + "s";
  const key = [index, n, done].join("/");
  if (previous === key) return;
  previous = key;
  tabs.forEach((tab, j) =>
    tab.setAttribute("aria-pressed", String(j === index)),
  );
  if (el("story").textContent !== stories[index])
    el("story").textContent = stories[index];
  el("panes").innerHTML = pane(b, false, n, done) + pane(b, true, n, done);
  const event = trace[n - 1];
  const right = done ? b.snapshot_rewind.trace.at(-1) : event;
  el("audit").innerHTML = event
    ? "<p>" +
      escapeText(event.decision.reason) +
      "</p><p>A · <code>" +
      event.merkle_root +
      "</code></p><p>B · <code>" +
      right.merkle_root +
      "</code></p>"
    : "Waiting for the first action.";
}
function buttonState() {
  const label = playing ? "Pause" : "Play";
  el("play").title = label;
  el("play").setAttribute("aria-label", label);
  el("play").textContent = playing ? "Ⅱ" : "▶";
}
function pause() {
  playing = false;
  cancelAnimationFrame(frame);
  buttonState();
}
function tick(now) {
  render(time + (Math.max(0, now - last) * speed) / 1000);
  last = now;
  if (time >= duration) pause();
  else frame = requestAnimationFrame(tick);
}
function play() {
  if (playing) return;
  if (previewStart !== null) render(previewStart);
  previewStart = null;
  if (time >= duration) render(0);
  playing = true;
  last = performance.now();
  buttonState();
  frame = requestAnimationFrame(tick);
}
el("run").onclick = () => {
  pause();
  previewStart = null;
  render(0);
  el("replay").scrollIntoView();
  play();
};
el("play").onclick = () => (playing ? pause() : play());
el("reset").onclick = () => {
  pause();
  previewStart = null;
  render(0);
  play();
};
el("seek").max = duration;
el("seek").oninput = (e) => {
  pause();
  previewStart = null;
  render(Number(e.target.value));
};
el("speed").onclick = () => {
  speed = speed === 2 ? 0.5 : speed * 2;
  el("speed").textContent = speed + "×";
};
render(4.5);

const layouts = ["Full copies", "File CAS", "Chunked Merkle"];
for (const [title, values] of [
  ["Median snapshot · ms", [115.84, 0.531, 1.622]],
  ["Database size · MB", [325.81, 11.24, 10.16]],
]) {
  el("charts").innerHTML +=
    '<div class="chart"><h3>' +
    title +
    "</h3>" +
    values
      .map(
        (value, i) =>
          '<div class="row">' +
          layouts[i] +
          "<strong>" +
          value +
          '</strong></div><div class="bar"><div style="width:' +
          (100 * value) / Math.max(...values) +
          '%"></div></div>',
      )
      .join("") +
    "</div>";
}
