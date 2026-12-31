// JavaScript ports of two Python projects, so they can run in the browser.
// Originals:
//   github.com/clowe-security/security-scripts  ssh_failed_login_detector.py
//   github.com/clowe-security/grc-triage        rules.py

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

const LOG_LINE =
  /^(?<time>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2}).*?]: (?<login>\w+).*?for (?:invalid user )?(?<user>[\w.-]+).*?from (?<ip>\d+\.\d+\.\d+\.\d+)/;

function parseTime(text) {
  const [month, day, clock] = text.split(/\s+/);
  const [h, m, s] = clock.split(":").map(Number);
  // Syslog has no year, so the current one is assumed, as in the original.
  return Date.UTC(new Date().getFullYear(), MONTHS.indexOf(month), Number(day), h, m, s) / 1000;
}

// Returns the first run of `threshold` failures inside the window, or null.
function findBurst(times, threshold = 3, windowSeconds = 300) {
  const sorted = [...times].sort((a, b) => a - b);
  for (let i = 0; i + threshold <= sorted.length; i++) {
    const end = sorted[i + threshold - 1];
    if (end - sorted[i] <= windowSeconds) return { start: sorted[i], end };
  }
  return null;
}

function detect(lines, threshold = 3, windowSeconds = 300) {
  const sources = new Map();
  for (const line of lines) {
    const match = LOG_LINE.exec(line);
    if (!match || match.groups.login !== "Failed") continue;
    const { time, user, ip } = match.groups;
    if (!sources.has(ip)) sources.set(ip, { ip, count: 0, users: new Set(), times: [] });
    const source = sources.get(ip);
    source.count += 1;
    source.users.add(user);
    source.times.push(parseTime(time));
  }
  for (const source of sources.values()) {
    source.burst = findBurst(source.times, threshold, windowSeconds);
  }
  return [...sources.values()];
}

const SEVERITY = {
  High: { High: "High", Moderate: "High", Low: "Moderate" },
  Moderate: { High: "High", Moderate: "Moderate", Low: "Low" },
  Low: { High: "Moderate", Moderate: "Low", Low: "Low" },
};

function applyRules({ route, impact, likelihood }) {
  const severity = SEVERITY[impact][likelihood];
  const overrides = [];
  if (severity === "High" && route === "Close") {
    route = "Review";
    overrides.push("Rule 1: High severity cannot close. Changed to Review.");
  }
  if (likelihood === "High" && route !== "Escalate") {
    route = "Escalate";
    overrides.push("Rule 2: High likelihood (evidence of use) always escalates.");
  }
  return { route, severity, overrides };
}

if (typeof module !== "undefined") module.exports = { detect, findBurst, applyRules };
