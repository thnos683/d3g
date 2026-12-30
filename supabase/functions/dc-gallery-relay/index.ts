import { createRemoteJWKSet, jwtVerify } from "npm:jose@6.1.3";

const issuer = "https://token.actions.githubusercontent.com";
const audience = "dc-monitor-seoul-relay";
const keys = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks`));

const workflowRef = "pxfr9/d3g/.github/workflows/dc-monitor.yml@refs/heads/main";
const acceptedEvents = new Set(["workflow_dispatch", "schedule"]);

const exposedHeaders = [
  "content-type", "content-length", "content-disposition", "location",
  "retry-after", "cf-mitigated",
];

function failure(status: number, message: string) {
  return Response.json({ error: message }, { status, headers: { "Cache-Control": "no-store" } });
}

function dcUrl(value: unknown) {
  if (typeof value !== "string" || value.length > 4096) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.username || url.password || url.port ||
      !["http:", "https:"].includes(url.protocol) ||
      !["dcinside.com", "dcinside.co.kr"].some((domain) =>
        url.hostname === domain || url.hostname.endsWith(`.${domain}`)
      )) return null;
  url.protocol = "https:";
  url.hash = "";
  return url;
}

Deno.serve(async (request) => {
  if (request.method !== "POST") return failure(405, "POST required");
  const bearer = request.headers.get("Authorization");
  if (!bearer?.startsWith("Bearer ")) return failure(401, "GitHub OIDC token required");
  try {
    const { payload } = await jwtVerify(bearer.slice(7), keys, {
      issuer, audience, algorithms: ["RS256"], requiredClaims: ["exp"],
    });
    if (
      payload.repository_id !== "1397399564" ||
      payload.repository_owner_id !== "335954762" ||
      payload.runner_environment !== "github-hosted" ||
      payload.workflow_ref !== workflowRef ||
      !acceptedEvents.has(String(payload.event_name))
    ) return failure(403, "Workflow is not authorized");
  } catch {
    return failure(401, "GitHub OIDC token rejected");
  }

  let input;
  try {
    input = JSON.parse(await request.text());
  } catch {
    return failure(400, "Invalid request body");
  }
  const target = dcUrl(input?.url);
  if (!target) return failure(400, "Invalid DCInside URL");

  const method = input.method;
  const headers = new Headers({
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
    "Accept-Language": "ko-KR,ko;q=0.9",
  });
  const referer = dcUrl(input.referer);
  if (referer) headers.set("Referer", referer.href);

  let body: URLSearchParams | undefined;
  if (method === "POST" && target.hostname === "m.dcinside.com" &&
      target.pathname === "/ajax/response-comment" && !target.search) {
    const { id, no, cpage } = input.form ?? {};
    if (typeof id !== "string" || !/^[a-zA-Z0-9_]{1,64}$/.test(id) ||
        typeof no !== "string" || !/^\d{1,12}$/.test(no) ||
        typeof cpage !== "string" || !/^\d{1,4}$/.test(cpage)) {
      return failure(400, "Invalid comment request");
    }
    headers.set("X-Requested-With", "XMLHttpRequest");
    headers.set("Referer", `https://m.dcinside.com/board/${id}/${no}`);
    body = new URLSearchParams({ id, no, cpage, managerskill: "", del_scope: "1", csort: "" });
  } else if (method !== "GET") {
    return failure(405, "Upstream method is not allowed");
  }

  const timeout = typeof input.timeoutMs === "number" && Number.isFinite(input.timeoutMs)
    ? Math.trunc(Math.max(1000, Math.min(90000, input.timeoutMs))) : 10000;
  try {
    const response = await fetch(target, {
      method, body, headers, redirect: "manual", signal: AbortSignal.timeout(timeout),
    });
    const outgoing = new Headers({
      "Content-Type": "application/octet-stream",
      "Cache-Control": "no-store",
      "X-DC-Upstream-Status": String(response.status),
      "X-DC-Upstream-Reason": response.statusText,
    });
    for (const name of exposedHeaders) {
      if (name === "content-length" && response.headers.has("content-encoding")) continue;
      const value = response.headers.get(name);
      if (value !== null) outgoing.set(`X-DC-${name}`, value);
    }
    return new Response(response.body, { headers: outgoing });
  } catch (error) {
    return failure(error instanceof DOMException && error.name === "TimeoutError" ? 504 : 502,
      "DCInside request failed");
  }
});
