"use strict";

// Display preserved events only. Playback never executes the recorded commands.
const terminalReplay = (() => {
  const root = document.getElementById("terminal-replay");
  const play = document.getElementById("terminal-play");
  const next = document.getElementById("terminal-next");
  const resetButton = document.getElementById("terminal-reset");
  const progress = document.getElementById("terminal-progress");
  const replayTitle = document.getElementById("replay-run-title");
  const announcement = document.getElementById("terminal-announcement");
  const ids = ["candidate", "control"];
  const panels = new Map();
  const loads = new Map();
  const fileDescriptions = {
    "starlette/middleware/cors.py": "The code that gives browsers permission to read a response.",
    "tests/middleware/test_cors.py": "Tests for cross-origin and private-network permissions.",
    "starlette/middleware/base.py": "How HTTP middleware passes responses and errors back to the caller.",
    "tests/middleware/test_base.py": "Tests for middleware, response streaming, and background errors.",
    "starlette/responses.py": "Response bodies, streaming responses, and file downloads.",
    "tests/test_responses.py": "Tests for response bodies, downloads, and disconnects.",
    "starlette/websockets.py": "Sending and receiving messages over WebSocket connections.",
    "tests/test_websockets.py": "Tests for WebSocket connections and responses.",
    "starlette/datastructures.py": "Shared state, uploaded files, and other request data structures.",
    "tests/test_datastructures.py": "Tests for uploaded files and other data structures.",
    "starlette/requests.py": "Reading request data, uploaded forms, and session information.",
    "tests/test_requests.py": "Tests for requests and their shared state.",
    "tests/test_formparsers.py": "Tests for form fields and uploaded files.",
    "starlette/middleware/sessions.py": "Storing session data in cookies and tracking changes.",
    "tests/middleware/test_session.py": "Tests for session cookies and cache settings.",
    "starlette/middleware/gzip.py": "Compressing responses and telling caches which version to use.",
    "tests/middleware/test_gzip.py": "Tests for compression and its cache headers.",
    "starlette/middleware/httpsredirect.py": "Redirecting requests to secure URLs.",
    "tests/middleware/test_https_redirect.py": "Tests for secure redirects and host names.",
    "starlette/middleware/trustedhost.py": "Checking which host names the application accepts.",
    "tests/middleware/test_trusted_host.py": "Tests for accepted and rejected host names.",
    "starlette/routing.py": "Matching request paths and host names to application routes.",
    "tests/test_routing.py": "Tests for URL and host routing.",
    "starlette/_utils.py": "Shared helpers for request paths, URLs, and form cleanup.",
    "tests/test__utils.py": "Tests for shared path and URL helpers.",
    "starlette/testclient.py": "The client used to test applications without running a server.",
    "tests/test_testclient.py": "Tests for the application test client and response metadata.",
    "tests/test_templates.py": "Tests for HTML templates and their response metadata.",
    "starlette/staticfiles.py": "Serving static files and checking whether a cached file is current.",
    "tests/test_staticfiles.py": "Tests for static files and cache validators.",
    "docs/middleware.md": "Documentation for middleware configuration.",
  };
  let runIndex = new URLSearchParams(window.location.search).get("run") === "2" ? 1 : 0;
  let taskRecording = null;
  let loadGeneration = 0;
  let total = 0;
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let step = 0;
  let timer = null;
  const animations = new Set();

  function element(tag, className, contents) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (contents !== undefined) node.textContent = contents;
    return node;
  }

  function recordedDuration(seconds) {
    const rounded = Math.round(seconds);
    return `${Math.floor(rounded / 60)}m ${rounded % 60}s`;
  }

  function preview(text, head = 7, tail = 3) {
    const lines = text.replace(/\r\n/g, "\n").split("\n");
    if (lines.length <= head + tail + 2 && text.length <= 1800) return { text, shortened: false };
    const beginning = lines.slice(0, head).join("\n").slice(0, 1300);
    const ending = tail ? lines.slice(-tail).join("\n").slice(-700) : "";
    return { text: beginning + "\n…\n" + ending, shortened: true, lines: lines.length };
  }

  function scroll(panel) {
    panel.log.scrollTop = panel.log.scrollHeight;
  }

  function typeText(node, text, panel, animate, complete) {
    if (!animate || reducedMotion.matches || !text.length) {
      node.textContent = text;
      complete();
      return;
    }
    const started = performance.now();
    const duration = Math.min(1100, Math.max(350, text.length * 4));
    const animation = { frame: null, finish: null };
    animation.finish = () => {
      cancelAnimationFrame(animation.frame);
      node.textContent = text;
      animations.delete(animation);
      complete();
    };
    function frame(now) {
      const fraction = Math.min(1, (now - started) / duration);
      node.textContent = text.slice(0, Math.ceil(text.length * fraction));
      scroll(panel);
      if (fraction < 1) animation.frame = requestAnimationFrame(frame);
      else animation.finish();
    }
    animations.add(animation);
    animation.frame = requestAnimationFrame(frame);
  }

  function finishAnimations() {
    for (const animation of Array.from(animations)) animation.finish();
  }

  function updateControls() {
    const ready = taskRecording !== null;
    play.disabled = !ready;
    play.textContent = timer !== null ? "Pause" : "Play";
    const title = ready ? `Replay · Run ${runIndex + 1}` : "Replay";
    if (replayTitle.textContent !== title) replayTitle.textContent = title;
    next.disabled = !ready || step >= total;
    resetButton.disabled = !ready || step === 0;
    resetButton.hidden = !ready || step === 0;
    progress.hidden = ready && step === 0;
    progress.textContent = !ready
      ? root.dataset.state === "loading" ? "Loading recorded work…" : root.dataset.state === "error" ? "Recording could not be loaded" : "Choose a task to replay"
      : step === 0 ? `Ready to replay · Run ${runIndex + 1}` : step === total ? `Run ${runIndex + 1} recordings complete` : `Run ${runIndex + 1} · Recorded action ${step} of ${total}`;
    root.dispatchEvent(new CustomEvent("replaystatechange", {
      detail: { ready, run: runIndex, playing: timer !== null },
    }));
  }

  function pause() {
    clearInterval(timer);
    timer = null;
    finishAnimations();
    updateControls();
  }

  function addFullRecord(entry, label, text) {
    const details = element("details", "terminal-full-record");
    const summary = element("summary", "", label);
    details.append(summary, element("pre", "terminal-raw", text));
    details.addEventListener("toggle", () => { if (details.open) pause(); });
    entry.append(details);
  }

  function appendEvent(panel, event, animate) {
    const entry = element("article", `terminal-entry entry-${event.kind}`);
    entry.dataset.eventId = event.id || "checker";
    panel.log.append(entry);
    const finish = () => scroll(panel);
    if (event.kind === "message") {
      entry.append(element("div", "terminal-entry-label", "AGENT"));
      const text = element("p", "terminal-message");
      entry.append(text);
      panel.phase.textContent = "Agent update";
      typeText(text, event.text, panel, animate, finish);
    } else if (event.kind === "command" || event.kind === "unfinished_command") {
      const unfinished = event.kind === "unfinished_command";
      if (!unfinished) panel.commands++;
      panel.phase.textContent = unfinished ? "Command completion not recorded" : `Command ${panel.commands} of ${panel.record.commands}`;
      const command = preview(event.command, 5, 0);
      const prompt = element("pre", "terminal-command");
      entry.append(prompt);
      typeText(prompt, "$ " + command.text, panel, animate, () => {
        const result = preview(event.output);
        if (event.output) entry.append(element("pre", "terminal-output", result.text));
        else if (!unfinished) entry.append(element("p", "terminal-no-output", "No output recorded."));
        const exit = event.exitCode;
        if (unfinished)
          entry.append(element("p", "terminal-no-output", "No completion or exit code was saved for this command."));
        else
          entry.append(element("span", `terminal-exit ${exit === 0 ? "exit-success" : "exit-failure"}`, exit === null ? "Exit code not recorded" : `exit ${exit}`));
        if (command.shortened || result.shortened)
          addFullRecord(entry, "Show full command and output", "$ " + event.command + "\n\n" + event.output);
        finish();
      });
    } else if (event.kind === "change") {
      panel.phase.textContent = "Editing files";
      entry.append(element("div", "terminal-entry-label", "FILES CHANGED"));
      for (const change of event.changes)
        entry.append(element("div", "terminal-changed-file", `${change.kind}  ${change.path.replace(/^\/workspace\//, "")}`));
      entry.append(element("p", "terminal-no-output", "The saved final patch is available in Code changes."));
      finish();
    } else if (event.kind === "checker") {
      panel.phase.textContent = event.resolved ? "Checker passed" : "Checker failed";
      entry.append(element("div", "terminal-entry-label", "RECORDED OFFLINE CHECKER"));
      entry.append(element("pre", `terminal-checker${event.resolved ? "" : " is-failed"}`, event.text));
      if (panel.record.outcome === "subject_timeout")
        entry.append(element("p", "terminal-no-output", `The agent timed out. Its saved code ${event.resolved ? "passed" : "failed"} the offline tests, but the attempt still counts as a timeout.`));
      finish();
    }
  }

  function showView(panel, view) {
    panel.log.hidden = view !== "log";
    panel.diff.hidden = view !== "diff";
    for (const button of panel.root.querySelectorAll("[data-view]"))
      button.setAttribute("aria-pressed", String(button.dataset.view === view));
  }

  function advance(animate = false) {
    finishAnimations();
    if (!taskRecording || step >= total) return;
    for (const id of ids) {
      const panel = panels.get(id);
      const event = panel.record.events[step];
      if (event) appendEvent(panel, event, animate);
      const shown = Math.min(step + 1, panel.record.events.length);
      panel.count.textContent = `${shown} of ${panel.record.events.length} actions`;
      if (shown === panel.record.events.length)
        panel.phase.textContent = `Finished · ${outcomeLabel(panel.record)}`;
    }
    step++;
    if (step >= total) {
      clearInterval(timer);
      timer = null;
      announcement.textContent = `Run ${runIndex + 1} recordings are complete. The recorded attempt outcomes and test results are shown in each terminal.`;
    }
    updateControls();
  }

  function reset() {
    pause();
    if (!taskRecording) return;
    step = 0;
    for (const panel of panels.values()) {
      panel.commands = 0;
      panel.phase.textContent = "Ready";
      panel.count.textContent = "No actions replayed";
      panel.log.replaceChildren(element("div", "terminal-welcome", `$ 0 / ${panel.record.commands} commands. Press Play.`));
      showView(panel, "log");
    }
    announcement.textContent = `Run ${runIndex + 1} recording reset. No commands are executed by this replay.`;
    updateControls();
  }

  for (const id of ids) {
    const pane = root.querySelector(`[data-arm="${id}"]`);
    const panel = {
      root: pane, record: null, commands: 0,
      phase: pane.querySelector(".terminal-phase"),
      log: pane.querySelector(".terminal-log"),
      diff: pane.querySelector(".terminal-diff"),
      count: pane.querySelector(".terminal-count"),
    };
    for (const button of pane.querySelectorAll("[data-view]"))
      button.addEventListener("click", () => { pause(); showView(panel, button.dataset.view); });
    panels.set(id, panel);
  }

  function loadRun(index) {
    if (!taskRecording) return;
    pause();
    runIndex = index;
    const recording = taskRecording.runs[runIndex];
    root.dataset.run = String(recording.run);
    total = Math.max(...ids.map((id) => recording.arms[id].events.length));
    const files = [...new Set(ids.flatMap((id) => recording.arms[id].files))].sort();
    document.getElementById("replay-files").replaceChildren(...files.map((file) => {
      const item = element("li");
      item.append(element("code", "", file));
      if (fileDescriptions[file]) item.append(element("span", "", fileDescriptions[file]));
      return item;
    }));
    for (const id of ids) {
      const panel = panels.get(id);
      const record = recording.arms[id];
      panel.record = record;
      const tokens = record.tokens === null ? "Tokens unavailable" : `${record.tokens.toLocaleString("en-US")} tokens`;
      panel.root.querySelector(".terminal-meta").textContent = `Run ${recording.run} · ${record.commands} commands · ${recordedDuration(record.seconds)} · ${tokens}`;
      const source = panel.root.querySelector(".terminal-source");
      source.href = record.source;
      source.hidden = false;
      source.setAttribute("aria-label", `Original ${record.name} event log, Run ${recording.run}`);
      panel.log.setAttribute("aria-label", `Recorded ${record.name} terminal, Run ${recording.run}`);
      panel.diff.setAttribute("aria-label", `Final recorded ${record.name} patch, Run ${recording.run}`);
      const result = panel.root.querySelector(".terminal-result");
      result.textContent = `Attempt: ${outcomeLabel(record)} · Tests: ${record.events.at(-1).resolved ? "passed" : "failed"}`;
      result.classList.toggle("is-failed", record.outcome !== "completed");
      const heading = element("div", "terminal-patch-heading", `Run ${recording.run} final patch · ${record.files.length} source ${record.files.length === 1 ? "file" : "files"} `);
      const originalPatch = element("a", "terminal-patch-source", "Original patch ↗");
      originalPatch.href = record.patchSource;
      heading.append(originalPatch);
      panel.diff.replaceChildren(heading);
      const patch = element("pre", "terminal-patch");
      // Omit generated cache files from the code view; the full patch stays linked.
      const codePatch = record.patch.split(/(?=^diff --git )/m).filter((block) => {
        const header = block.split("\n", 1)[0];
        return record.files.some((file) => header.endsWith(` b/${file}`));
      }).join("");
      const patchLines = codePatch.split("\n");
      for (const [lineIndex, line] of patchLines.entries()) {
        const kind = line.startsWith("+") && !line.startsWith("+++") ? "diff-add" : line.startsWith("-") && !line.startsWith("---") ? "diff-remove" : line.startsWith("@@") || line.startsWith("diff ") ? "diff-heading" : "";
        patch.append(element("span", kind, line + (lineIndex < patchLines.length - 1 ? "\n" : "")));
      }
      panel.diff.append(codePatch ? patch : element("p", "terminal-no-output", "No source code changes were saved for this attempt."));
    }
    reset();
    announcement.textContent = `Run ${recording.run} selected. Both terminal recordings are ready.`;
  }

  function outcomeLabel(record) {
    return { completed: "passed", checker_unresolved: "failed", subject_timeout: "timed out" }[record.outcome];
  }

  function loadRecording(task) {
    if (window.recordedTasks?.[task]) return Promise.resolve(window.recordedTasks[task]);
    if (loads.has(task)) return loads.get(task);
    const loading = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = replayIndex[task];
      script.onload = () => {
        script.remove();
        const recording = window.recordedTasks?.[task];
        if (recording) resolve(recording);
        else reject(new Error(`No recording found for ${task}`));
      };
      script.onerror = () => {
        script.remove();
        reject(new Error(`Could not load the recording for ${task}`));
      };
      document.head.append(script);
    }).catch((error) => { loads.delete(task); throw error; });
    loads.set(task, loading);
    return loading;
  }

  function clearPanels(message) {
    for (const panel of panels.values()) {
      panel.record = null;
      panel.phase.textContent = "";
      panel.count.textContent = "";
      panel.root.querySelector(".terminal-meta").textContent = "";
      panel.root.querySelector(".terminal-result").textContent = "";
      panel.root.querySelector(".terminal-source").hidden = true;
      panel.log.replaceChildren(element("div", "terminal-welcome", message));
      panel.diff.replaceChildren();
      showView(panel, "log");
    }
  }

  function clear() {
    loadGeneration++;
    pause();
    taskRecording = null;
    step = total = 0;
    root.dataset.state = "idle";
    root.setAttribute("aria-busy", "false");
    delete root.dataset.task;
    delete root.dataset.run;
    document.getElementById("replay-prompt").open = false;
    document.getElementById("replay-original-prompt").textContent = "";
    document.getElementById("replay-files").replaceChildren();
    clearPanels("");
    updateControls();
  }

  async function loadTask(task) {
    const generation = ++loadGeneration;
    pause();
    taskRecording = null;
    step = total = 0;
    root.dataset.task = task;
    root.dataset.state = "loading";
    root.setAttribute("aria-busy", "true");
    document.getElementById("replay-prompt").open = false;
    document.getElementById("replay-original-prompt").textContent = "Loading the recorded prompt…";
    document.getElementById("replay-files").replaceChildren();
    clearPanels("Loading recorded work…");
    updateControls();
    try {
      const recording = await loadRecording(task);
      if (generation !== loadGeneration) return;
      taskRecording = recording;
      root.dataset.state = "ready";
      root.setAttribute("aria-busy", "false");
      document.getElementById("replay-original-prompt").textContent = recording.prompt;
      loadRun(runIndex);
    } catch (error) {
      if (generation !== loadGeneration) return;
      root.dataset.state = "error";
      root.setAttribute("aria-busy", "false");
      document.getElementById("replay-original-prompt").textContent = "The recorded prompt could not be loaded.";
      clearPanels("The recording could not be loaded. Reload this page to try again.");
      announcement.textContent = "The recording could not be loaded. Reload this page to try again.";
      updateControls();
    }
  }

  function selectRun(index) {
    if (!taskRecording || (index !== 0 && index !== 1)) return;
    if (index !== runIndex) loadRun(index);
  }

  play.addEventListener("click", () => {
    if (!taskRecording) return;
    if (timer !== null) { pause(); announcement.textContent = "Playback paused."; return; }
    if (step >= total) reset();
    for (const panel of panels.values()) {
      showView(panel, "log");
      if (step === 0) panel.log.replaceChildren();
    }
    timer = setInterval(() => advance(true), 1900);
    advance(true);
    announcement.textContent = "Playing the two recordings in their original order, paced for reading.";
    updateControls();
  });
  next.addEventListener("click", () => {
    if (!taskRecording) return;
    pause();
    for (const panel of panels.values()) {
      showView(panel, "log");
      if (step === 0) panel.log.replaceChildren();
    }
    advance(false);
    announcement.textContent = `Showing recorded action ${step} of ${total}.`;
  });
  resetButton.addEventListener("click", reset);
  document.addEventListener("visibilitychange", () => { if (document.hidden) pause(); });
  updateControls();
  return { loadTask, selectRun, clear, reset, pause };
})();
