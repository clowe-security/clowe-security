{
  const $ = (id) => document.getElementById(id);
  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };

  // SSH detector
  const line = (time, pid, user, ip, port) =>
    `Sep 4 ${time} server01 sshd[${pid}]: Failed password for ${user} from ${ip} port ${port} ssh2`;

  const SAMPLES = {
    burst: $("log").value.trim(),
    slow: [
      line("01:12:09", 2101, "root", "203.0.113.42", 40112),
      line("02:15:41", 2102, "admin", "203.0.113.42", 40157),
      line("03:09:22", 2103, "root", "203.0.113.42", 40203),
      line("04:18:55", 2104, "invalid user backup", "203.0.113.42", 40261),
      line("05:11:37", 2105, "root", "203.0.113.42", 40318),
      line("06:14:03", 2106, "invalid user deploy", "203.0.113.42", 40377),
      line("03:30:10", 2107, "john.doe", "198.51.100.8", 50001),
    ].join("\n"),
  };

  const runDetector = () => {
    const minutes = Number($("window").value);
    const threshold = Number($("threshold").value);
    $("window-out").textContent = `${minutes} min`;
    $("threshold-out").textContent = `${threshold} failures`;

    const found = detect($("log").value.split("\n"), threshold, minutes * 60);
    const all = found.flatMap((s) => s.times);
    const first = all.reduce((a, b) => Math.min(a, b), Infinity);
    const span = Math.max(all.reduce((a, b) => Math.max(a, b), -Infinity) - first, 1);
    const at = (t) => `${2 + ((t - first) / span) * 96}%`;

    $("strips").replaceChildren(
      ...found.map((s) => {
        const row = el("li", s.burst ? "strip alert" : "strip");
        const head = el("div", "strip-head");
        head.append(el("b", "", s.ip), el("span", "", s.burst ? "Alert" : "No alert"));
        const track = el("div", "track");
        track.setAttribute("aria-hidden", "true");
        if (s.burst) {
          const band = el("i", "band-mark");
          band.style.left = at(s.burst.start);
          band.style.width = `calc(${at(s.burst.end)} - ${at(s.burst.start)})`;
          track.append(band);
        }
        for (const t of s.times) {
          const dot = el("i", "dot");
          dot.style.left = at(t);
          track.append(dot);
        }
        const plural = s.count === 1 ? "failure" : "failures";
        row.append(head, track, el("p", "", `${s.count} ${plural} as ${[...s.users].join(", ")}`));
        return row;
      })
    );

    const alerts = found.filter((s) => s.burst).length;
    const missed = found.some((s) => !s.burst && s.count >= threshold);
    let verdict = `${alerts} of ${found.length} source IPs alert.`;
    if (!found.length) verdict = "No failed logins found in this log.";
    else if (missed)
      verdict += " At least one has enough failures but spreads them out past the window. That is a real blind spot in this design, and widening the window trades it for false positives.";
    $("verdict").textContent = verdict;
  };

  for (const id of ["log", "window", "threshold"]) $(id).addEventListener("input", runDetector);
  for (const button of document.querySelectorAll("[data-sample]")) {
    button.addEventListener("click", () => {
      $("log").value = SAMPLES[button.dataset.sample];
      $("window").value = 5;
      $("threshold").value = 3;
      runDetector();
    });
  }
  runDetector();

  // GRC guardrails
  const form = $("rules");
  const runRules = () => {
    const input = Object.fromEntries(new FormData(form));
    const out = applyRules(input);
    $("severity").textContent = out.severity;
    $("route").textContent = out.route;
    $("desk").classList.toggle("overridden", out.overrides.length > 0);
    $("why").textContent = out.overrides.length
      ? out.overrides.join(" ")
      : "No rule fired. The model's route goes to the human reviewer as is.";
  };
  form.addEventListener("change", runRules);
  form.addEventListener("submit", (event) => event.preventDefault());
  runRules();
}
