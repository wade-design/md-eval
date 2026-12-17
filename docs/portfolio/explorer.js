"use strict";

const byId = (id) => document.getElementById(id);
const labels = {
  "websocket-denial": [
    "WebSocket denials",
    "Let a server send a streaming or file response when it declines a WebSocket connection.",
  ],
  "cors-origin": [
    "Cross-origin requests",
    "Return the requesting origin when a browser makes a credentialed cross-origin request.",
  ],
  "state-mapping": [
    "Shared application state",
    "Let developers access shared application state like a dictionary or through attributes.",
  ],
  "cors-private-network": [
    "Private-network requests",
    "Give applications an explicit way to allow browser preflight requests to private networks.",
  ],
  "exception-context": [
    "Exception context",
    "Keep the original cause visible when an application error passes through middleware.",
  ],
  "uploadfile-rollover": [
    "Large file uploads",
    "Move upload writes off the main thread when a file grows large enough to spill onto disk.",
  ],
  "background-exception": [
    "Background errors",
    "Surface failures from background work even after the response body has been sent.",
  ],
  "http-disconnect": [
    "HTTP disconnects",
    "Stop streaming a response cleanly when the client disconnects.",
  ],
  "session-tracking": [
    "Session cookies",
    "Write a session cookie only when its contents change, and account for session access when caching.",
  ],
  "range-crlf": [
    "Byte-range responses",
    "Format multipart file responses so their separators and reported lengths agree.",
  ],
  "gzip-vary": [
    "Gzip caching",
    "Tell caches when the response depends on the compression formats a client accepts.",
  ],
  "malformed-host": [
    "Malformed hosts",
    "Handle invalid host names consistently when building URLs and redirects.",
  ],
  "ws-disconnected": [
    "WebSocket disconnects",
    "Distinguish application actions after a disconnect from other WebSocket errors.",
  ],
  "debug-extension": [
    "Test client metadata",
    "Preserve additional debugging information in responses returned by the test client.",
  ],
  "suffix-range": [
    "File suffix ranges",
    "Return the whole file when a request asks for more trailing bytes than the file contains.",
  ],
  "form-context-cleanup": [
    "Form cleanup",
    "Close uploaded files when form processing finishes, including when an error occurs.",
  ],
  "staticfiles-weak-etag": [
    "File cache validators",
    "Recognize matching file validators so the server can skip sending an unchanged file.",
  ],
  "root-path-boundary": [
    "Route boundaries",
    "Match the full path segment when removing a routing prefix from a request.",
  ],
};
const arms = [
  { id: "candidate", name: "MD" },
  { id: "control", name: "No MD" },
];
const outcomes = {
  completed: "Pass",
  checker_unresolved: "Failed",
  subject_timeout: "Timeout",
};
const replayDescriptions = {
  "websocket-denial": "A WebSocket keeps a connection open so a browser and server can exchange messages. This task fixed how a server sends a streamed message or file when it declines that connection.",
  "cors-origin": "A cross-origin request is a web page asking a different website for data. For example, a page on shop.example might ask api.example for account details. The browser needs permission to let the page read the response.",
  "state-mapping": "Application state holds information shared with request handlers. This task made that information work like a Python dictionary while keeping the existing way of accessing it through attributes.",
  "cors-private-network": "A browser may check permission before a website contacts a server on a private network. This task added an explicit setting to allow those requests while continuing to deny them by default.",
  "exception-context": "An error can include an earlier error that explains what went wrong. This task kept that original explanation intact when the error passed through Starlette's HTTP middleware.",
  "uploadfile-rollover": "Small uploaded files can stay in memory; larger files move to disk. This task made a write that triggers that move run in a worker thread so it would not block other requests.",
  "background-exception": "A response can run background work after sending its body. This task made failures in that work reach the caller instead of disappearing inside HTTP middleware.",
  "http-disconnect": "A streaming response sends its body a piece at a time. This task made Starlette stop that work and report a disconnect when it could no longer send data to the client.",
  "session-tracking": "Session cookies let an application remember information between requests. This task avoided rewriting unchanged cookies and told caches when a response depended on session data.",
  "range-crlf": "A browser can ask for several parts of a file in one request. This task corrected the separators and length information in that response so the parts could be read correctly.",
  "gzip-vary": "Gzip makes response bodies smaller for clients that accept compression. This task told caches when a response could have a compressed version, including when the current client did not ask for one.",
  "malformed-host": "The Host header tells a server which website a request is for. This task made Starlette handle malformed host names consistently when building URLs, matching routes, and redirecting to HTTPS.",
  "ws-disconnected": "A WebSocket lets a browser and server exchange messages over an open connection. This task added a specific error for trying to use a connection after it had disconnected.",
  "debug-extension": "Starlette's test client lets developers inspect responses without starting a server. This task kept all debugging information attached to a response, including information unrelated to HTML templates.",
  "suffix-range": "A client can request the last few bytes of a file. This task made a request for more trailing bytes than the file contains return the whole file with accurate length information.",
  "form-context-cleanup": "Submitted forms can include uploaded files that need to be closed after use. This task added automatic cleanup when form processing finished, even if it raised an error.",
  "staticfiles-weak-etag": "Browsers send file identifiers to check whether their cached copy is current. This task made Starlette recognize matching identifiers separated by spaces or tabs and avoid sending an unchanged file again.",
  "root-path-boundary": "Applications can sit behind a shared URL prefix, such as /root. This task made routing remove that prefix only at a complete path boundary, so a route such as /root-queue would still work.",
};
const taskSelect = byId("task");
const usNumber = new Intl.NumberFormat("en-US");
let replayTask = "cors-origin";

function duration(seconds) {
  const rounded = Math.round(seconds);
  if (rounded >= 3600)
    return `${Math.floor(rounded / 3600)}h ${Math.floor((rounded % 3600) / 60)}m ${rounded % 60}s`;
  return `${Math.floor(rounded / 60)}m ${rounded % 60}s`;
}

function renderPair() {
  const showAll = taskSelect.value === "all";
  const taskKey = showAll ? replayTask : taskSelect.value;
  replayTask = taskKey;
  const task = study.tasks[taskKey];
  byId("all-results").hidden = !showAll;
  byId("selected-results").hidden = showAll;
  byId("task-intro").hidden = showAll;
  taskSelect.classList.toggle("task-excluded", !showAll && !task.eligible);
  byId("replay-brief").classList.toggle("task-excluded", !showAll && !task.eligible);

  byId("replay").hidden = showAll;
  byId("replay-title").textContent = labels[taskKey][0];
  byId("replay-brief").textContent = replayDescriptions[taskKey];
  if (showAll) terminalReplay.clear();
  else terminalReplay.loadTask(taskKey);

  byId("pair-table").replaceChildren(
    ...task.repeats.map((_, run) => createRunCard(task, taskKey, run)),
  );
  for (const run of [1, 2]) {
    const records = byId(`run-${run}-records`);
    records.href = `replays/${taskKey}-run-${run}-attempts.json`;
    records.setAttribute("aria-label", `Run ${run} attempt records for ${labels[taskKey][0]}`);
  }
  const inclusion = document.createElement("strong");
  inclusion.className = task.eligible ? "status-passed" : "status-failed";
  inclusion.textContent = `This task is ${task.eligible ? "included in" : "excluded from"} the overall time and token totals and percentage reductions shown in All Results.`;
  byId("results-inclusion-note").replaceChildren(
    inclusion,
    document.createTextNode(" Only tasks where MD and No MD passed in both runs (all four attempts) count toward those figures. Pass counts use all 36 attempts per condition."),
  );
}

function createRunCard(task, taskKey, repeat) {
  const pair = task.repeats[repeat];
  const passed = arms.every((arm) => pair[arm.id].outcome === "completed");
  const runStatus = passed ? "Passed" : "Failed";
  const card = document.createElement("article");
  card.className = "run-card";
  card.dataset.runCard = String(repeat);
  card.setAttribute("aria-labelledby", `run-${repeat + 1}-title`);
  const heading = document.createElement("div");
  heading.className = "run-heading";
  const title = document.createElement("h3");
  title.id = `run-${repeat + 1}-title`;
  title.className = "run-title";
  title.append(`Run ${repeat + 1} `);
  const status = document.createElement("span");
  status.className = `run-status ${passed ? "status-passed" : "status-failed"}`;
  const mark = document.createElement("span");
  mark.setAttribute("aria-hidden", "true");
  mark.textContent = passed ? "✓ " : "× ";
  status.append(mark, runStatus);
  title.append(status);
  const select = document.createElement("button");
  select.type = "button";
  select.className = "run-select";
  select.textContent = "Click to replay";
  select.disabled = true;
  select.setAttribute("aria-label", `Click to replay Run ${repeat + 1}`);
  select.setAttribute("aria-controls", "terminal-replay");
  select.setAttribute("aria-pressed", "false");
  select.addEventListener("click", () => {
    terminalReplay.selectRun(repeat);
  });
  heading.append(title, select);
  const table = document.createElement("table");
  table.className = "summary-table task-results-table";
  table.setAttribute(
    "aria-label",
    `${labels[taskKey][0]}, Run ${repeat + 1}: ${runStatus}. Final recorded results, regardless of replay position.`,
  );
  table.setAttribute("aria-describedby", "results-inclusion-note");
  table.innerHTML =
    '<thead><tr><td></td><th scope="col" class="condition-md"><span class="condition-label"><span class="condition-dot" aria-hidden="true"></span>MD</span></th><th scope="col" class="condition-no-md"><span class="condition-label"><span class="condition-dot" aria-hidden="true"></span>No MD</span></th></tr></thead><tbody></tbody>';
  const metrics = [
    { label: "Time", value: (record) => duration(record.seconds) },
    {
      label: "Tokens",
      title: "Uncached input tokens plus output tokens",
      value: (record) => record.tokens === null ? "Unavailable" : usNumber.format(record.tokens),
    },
    {
      label: "Commands",
      value: (record) => Array.from(record.trace).filter((kind) => kind === "C").length,
    },
  ];
  if (!passed)
    metrics.push({ label: "Outcome", value: (record) => outcomes[record.outcome], plain: true });
  for (const metric of metrics) {
    const row = table.tBodies[0].insertRow();
    const name = document.createElement("th");
    name.scope = "row";
    name.textContent = metric.label;
    if (metric.title) name.title = metric.title;
    row.append(name);
    for (const arm of arms) {
      const cell = row.insertCell();
      const value = metric.value(pair[arm.id]);
      if (metric.plain || value === "Unavailable") {
        cell.textContent = value;
        if (value === "Unavailable") cell.className = "metric-unavailable";
        if (metric.plain)
          cell.className = pair[arm.id].outcome === "completed" ? "status-passed" : "status-failed";
      } else {
        const wrapper = document.createElement("div");
        wrapper.className = "summary-value";
        const number = document.createElement("strong");
        number.textContent = value;
        wrapper.append(number);
        cell.append(wrapper);
      }
    }
  }
  card.append(heading, table);
  card.addEventListener("click", (event) => {
    if (!event.target.closest("a, button") && !select.disabled) select.click();
  });
  return card;
}

byId("terminal-replay").addEventListener("replaystatechange", ({ detail }) => {
  for (const card of byId("pair-table").querySelectorAll(".run-card")) {
    const active = detail.ready && Number(card.dataset.runCard) === detail.run;
    card.classList.toggle("is-selected", active);
    const select = card.querySelector(".run-select");
    select.disabled = !detail.ready;
    select.setAttribute("aria-pressed", String(active));
    select.textContent = active ? detail.playing ? "Replaying below" : "Replay below" : "Click to replay";
    select.setAttribute("aria-label", `${select.textContent}, Run ${Number(card.dataset.runCard) + 1}`);
  }
});

taskSelect.add(new Option("All Results", "all"));
const orderedTasks = Object.keys(study.tasks).sort(
  (a, b) => Number(study.tasks[b].eligible) - Number(study.tasks[a].eligible),
);
for (const key of orderedTasks) {
  const excluded = !study.tasks[key].eligible;
  const option = new Option(labels[key][0] + (excluded ? " (Excluded)" : ""), key);
  option.classList.toggle("task-excluded", excluded);
  taskSelect.add(option);
}
const initialTask = new URLSearchParams(window.location.search).get("task");
taskSelect.value = initialTask && study.tasks[initialTask] ? initialTask : "all";
taskSelect.addEventListener("change", renderPair);
const resourceTasks = Object.values(study.tasks).filter((task) => task.eligible);
for (const [key, prefix, arm] of [
  ["md", "md", "candidate"],
  ["no_md", "no-md", "control"],
]) {
  const { passed, total } = study.correctness[key];
  byId(`summary-${prefix}-passed`).textContent = `${passed}/${total}`;
  const records = resourceTasks.flatMap((task) =>
    task.repeats.map((pair) => pair[arm]),
  );
  byId(`summary-${prefix}-time`).textContent = duration(
    records.reduce((sum, record) => sum + record.seconds, 0),
  );
  byId(`summary-${prefix}-tokens`).textContent = usNumber.format(
    records.reduce((sum, record) => sum + record.tokens, 0),
  );
}
for (const key of ["wall", "token"])
  byId("summary-" + key).textContent = Math.abs(study.effects[key].change).toFixed(1) + "%";
byId("md-instructions-source").textContent = study.instructionsMarkdown;
renderPair();
