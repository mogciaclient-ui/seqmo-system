const origin = new URL(process.argv[2] ?? "http://127.0.0.1:3000");
if (!["http:", "https:"].includes(origin.protocol) || origin.username || origin.password) throw new Error("Invalid deployment URL");
const checks = [
  ["/health", 200], ["/login", 200],
  ["/v1/projects/anonymous-check/monitoring-status?org=anonymous-check", 401],
];
for (const [path, expected] of checks) {
  const response = await fetch(new URL(path, origin), { redirect: "manual", signal: AbortSignal.timeout(30_000) });
  if (response.status !== expected) throw new Error(`${path}: expected ${expected}, received ${response.status} (check deployment protection/auth configuration)`);
  if (path === "/health") {
    const health = await response.json();
    if (health.role !== "dashboard" || health.status !== "alive") throw new Error("Unexpected service role");
  } else await response.body?.cancel();
  console.log(`OK ${path}: ${expected}`);
}
console.log("Anonymous HTTP checks only. Sign-in, IAM, PDF, monitoring and delivery still require end-to-end verification.");
