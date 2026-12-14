/**
 * Manages a RabbitMQ broker through its management HTTP API.
 *
 * The definition declares the broker's wanted state: virtual hosts, users,
 * permissions, policies, exchanges, queues and bindings, plus the users,
 * virtual hosts and policies that must be absent. `plan` compares that state
 * with the broker and records what would change, without changing anything.
 * `apply` makes the same comparison and then makes the changes. Both are
 * idempotent: a second `apply` finds nothing to do.
 *
 * User passwords are checked against the stored password hash locally
 * (SHA-256, SHA-512 or MD5 with the broker's 4-byte salt), so an unchanged
 * password is never rewritten. RabbitMQ 4.x returns the hash only in the
 * definitions export, which needs the administrator tag; without it a
 * declared password counts as unverifiable and is set again. Exchanges and queues cannot be redeclared with
 * other properties; a mismatch is reported as a conflict, and `apply` refuses
 * to change anything while one exists. Nothing is removed unless it is listed
 * in an `absent*` argument.
 *
 * `overview` records versions, listeners, node resources and object totals.
 * `health` runs the broker's own health checks (alarms, virtual hosts, TLS
 * certificate expiry, listener ports) and fails when one fails.
 *
 * Needs the `rabbitmq_management` plugin. `plan` and `apply` need a user with
 * the `administrator` tag (reading users and permissions needs it); `overview`
 * and `health` work with `monitoring` (the overview then lists no users).
 *
 * @module
 */
import { z } from "npm:zod@4";
import https from "node:https";
import http from "node:http";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import { isIP } from "node:net";

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

const Name = z.string().min(1).max(255);
const Args = z.record(z.string(), z.unknown());

/** A virtual host the broker must have. */
export const VhostSchema = z.object({
  name: Name.describe("Virtual host name, e.g. `/` or `orders`."),
  description: z.string().optional().describe(
    "Free-form description. Left as the broker has it when unset.",
  ),
  tags: z.array(z.string().min(1)).optional().describe(
    "Virtual host tags. Left as the broker has them when unset.",
  ),
  defaultQueueType: z.enum(["classic", "quorum", "stream"]).optional()
    .describe(
      "Queue type for queues declared without x-queue-type. Left as the broker has it when unset.",
    ),
});

/** A user the broker must have. */
export const UserSchema = z.object({
  name: Name.describe("User name."),
  password: z.string().min(1).meta({ sensitive: true }).optional().describe(
    "Password. Wire it with a vault.get(...) expression. Left out: a new user gets no password (certificate or other auth only), an existing one keeps the password it has.",
  ),
  tags: z.array(z.string().min(1)).default([]).describe(
    "User tags, e.g. administrator, monitoring, management, policymaker. An empty list is an application user with no management access.",
  ),
});

/** Permissions of one user in one virtual host. */
export const PermissionSchema = z.object({
  user: Name.describe("User name."),
  vhost: Name.describe("Virtual host name."),
  configure: z.string().default(".*").describe(
    "Regex of resource names the user may configure (declare, delete). Empty string for none.",
  ),
  write: z.string().default(".*").describe(
    "Regex of resource names the user may write to (publish, bind from).",
  ),
  read: z.string().default(".*").describe(
    "Regex of resource names the user may read from (consume, bind to).",
  ),
});

/** A policy in one virtual host. */
export const PolicySchema = z.object({
  vhost: Name.describe("Virtual host name."),
  name: Name.describe("Policy name."),
  pattern: z.string().describe(
    "Regex matched against queue or exchange names.",
  ),
  applyTo: z.enum([
    "all",
    "queues",
    "exchanges",
    "classic_queues",
    "quorum_queues",
    "streams",
  ]).default("all").describe("What the policy applies to."),
  definition: Args.describe(
    'Policy definition, e.g. { "max-length": 10000, "overflow": "reject-publish" }.',
  ),
  priority: z.number().int().default(0).describe(
    "Priority; the highest matching policy wins.",
  ),
});

/** An exchange the broker must have. */
export const ExchangeSchema = z.object({
  vhost: Name.describe("Virtual host name."),
  name: Name.refine((n) => !n.startsWith("amq."), {
    message: "names starting with amq. are reserved by the broker",
  }).describe("Exchange name (not the default exchange, not amq.*)."),
  type: z.string().min(1).default("direct").describe(
    "Exchange type: direct, fanout, topic, headers, or a plugin's type.",
  ),
  durable: z.boolean().default(true).describe("Survives a broker restart."),
  autoDelete: z.boolean().default(false).describe(
    "Deleted when its last binding is removed.",
  ),
  internal: z.boolean().default(false).describe(
    "Clients cannot publish to it directly.",
  ),
  arguments: Args.default({}).describe(
    'Optional arguments, e.g. { "alternate-exchange": "unrouted" }.',
  ),
});

/** A queue the broker must have. */
export const QueueSchema = z.object({
  vhost: Name.describe("Virtual host name."),
  name: Name.refine((n) => !n.startsWith("amq."), {
    message: "names starting with amq. are reserved by the broker",
  }).describe("Queue name (not amq.*)."),
  type: z.enum(["classic", "quorum", "stream"]).default("quorum").describe(
    "Queue type. Quorum queues are the durable, replicated default.",
  ),
  durable: z.boolean().default(true).describe(
    "Survives a broker restart (must be true for quorum queues and streams).",
  ),
  autoDelete: z.boolean().default(false).describe(
    "Deleted when its last consumer goes (classic queues only).",
  ),
  arguments: Args.default({}).describe(
    'Optional arguments other than x-queue-type, e.g. { "x-max-length": 1000 }. Prefer policies for anything a policy can set.',
  ),
});

/** A binding from an exchange to a queue or another exchange. */
export const BindingSchema = z.object({
  vhost: Name.describe("Virtual host name."),
  source: Name.describe("Source exchange (not the default exchange)."),
  destination: Name.describe("Destination queue or exchange."),
  destinationType: z.enum(["queue", "exchange"]).default("queue").describe(
    "Whether destination is a queue or an exchange.",
  ),
  routingKey: z.string().default("").describe("Routing (binding) key."),
  arguments: Args.default({}).describe(
    "Binding arguments (headers exchanges match on these).",
  ),
});

/** A policy, exchange or queue that must not exist. */
export const ObjectRefSchema = z.object({
  vhost: Name.describe("Virtual host name."),
  name: Name.describe("Object name."),
});

/** A permission (user in a virtual host) that must not exist. */
export const PermissionRefSchema = z.object({
  user: Name.describe("User name."),
  vhost: Name.describe("Virtual host name."),
});

/** A binding that must not exist. */
export const BindingRefSchema = BindingSchema.describe(
  "Matched on vhost, source, destination, destinationType, routingKey and arguments.",
);

/** True for an http(s) URL without credentials in it. */
function isApiUrl(v: string): boolean {
  try {
    const u = new URL(v);
    return (u.protocol === "https:" || u.protocol === "http:") &&
      !u.username && !u.password;
  } catch {
    return false;
  }
}

const GlobalArgsSchema = z.object({
  url: z.string().refine(isApiUrl, {
    message:
      "must be an http:// or https:// URL without a user name or password in it",
  }).describe(
    "Management API base URL, e.g. https://mq.example.com:15671. A trailing /api is accepted. Use https: over http: the API user's password travels in every request.",
  ),
  username: Name.describe("Management API user."),
  password: z.string().meta({ sensitive: true }).describe(
    "Password of the management API user. Wire it with a vault.get(...) expression.",
  ),
  caCert: z.string().optional().describe(
    "PEM CA certificate(s) to trust for an https URL, for a broker whose certificate comes from a private CA. Default: the system trust store.",
  ),
  skipTlsVerify: z.boolean().default(false).describe(
    "Do not verify the broker's TLS certificate. Use caCert instead where you can.",
  ),
  timeoutSeconds: z.number().int().min(1).max(600).default(30).describe(
    "Time limit for each API request.",
  ),
  vhosts: z.array(VhostSchema).default([]).describe(
    "Virtual hosts that must exist.",
  ),
  users: z.array(UserSchema).default([]).describe("Users that must exist."),
  permissions: z.array(PermissionSchema).default([]).describe(
    "Permissions to set, one per user and virtual host.",
  ),
  policies: z.array(PolicySchema).default([]).describe(
    "Policies that must exist.",
  ),
  exchanges: z.array(ExchangeSchema).default([]).describe(
    "Exchanges that must exist.",
  ),
  queues: z.array(QueueSchema).default([]).describe("Queues that must exist."),
  bindings: z.array(BindingSchema).default([]).describe(
    "Bindings that must exist.",
  ),
  absentUsers: z.array(Name).default([]).describe(
    "Users to delete if present, e.g. [guest].",
  ),
  absentVhosts: z.array(Name).default([]).describe(
    "Virtual hosts to delete if present. Deleting a virtual host deletes every queue and message in it.",
  ),
  absentPolicies: z.array(ObjectRefSchema).default([]).describe(
    "Policies to delete if present.",
  ),
  absentPermissions: z.array(PermissionRefSchema).default([]).describe(
    "Permissions to revoke if present (the user keeps its other virtual hosts).",
  ),
  absentBindings: z.array(BindingRefSchema).default([]).describe(
    "Bindings to delete if present, e.g. the old one after a routing key change.",
  ),
  absentExchanges: z.array(ObjectRefSchema).default([]).describe(
    "Exchanges to delete if present (their bindings go with them).",
  ),
  absentQueues: z.array(ObjectRefSchema).default([]).describe(
    "Queues to delete if present. Deleting a queue deletes its messages.",
  ),
});

/** The behavior's global arguments, after defaults are applied. */
export type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

const HealthArgsSchema = z.object({
  ports: z.array(z.number().int().min(1).max(65535)).default([]).describe(
    "Listener ports that must be open on the node, e.g. [5671, 15671].",
  ),
  certificateExpiryDays: z.number().int().min(0).max(3650).default(30)
    .describe(
      "Fail when a TLS listener's certificate expires within this many days. 0 skips the check.",
    ),
  failOnUnhealthy: z.boolean().default(true).describe(
    "Fail the method when a check fails (the record is written first).",
  ),
});

type HealthArgs = z.infer<typeof HealthArgsSchema>;

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

const NodeSchema = z.object({
  name: z.string(),
  running: z.boolean(),
  uptimeSeconds: z.number().nullable(),
  memUsed: z.number().nullable(),
  memLimit: z.number().nullable(),
  memAlarm: z.boolean(),
  diskFree: z.number().nullable(),
  diskFreeLimit: z.number().nullable(),
  diskFreeAlarm: z.boolean(),
  fdUsed: z.number().nullable(),
  fdTotal: z.number().nullable(),
});

const OverviewSchema = z.object({
  url: z.string(),
  clusterName: z.string().nullable(),
  node: z.string().nullable(),
  rabbitmqVersion: z.string().nullable(),
  erlangVersion: z.string().nullable(),
  managementVersion: z.string().nullable(),
  listeners: z.array(z.object({
    node: z.string(),
    protocol: z.string(),
    ip: z.string(),
    port: z.number(),
  })),
  nodes: z.array(NodeSchema),
  totals: z.object({
    connections: z.number().nullable(),
    channels: z.number().nullable(),
    exchanges: z.number().nullable(),
    queues: z.number().nullable(),
    consumers: z.number().nullable(),
    messages: z.number().nullable(),
    messagesReady: z.number().nullable(),
    messagesUnacknowledged: z.number().nullable(),
  }).describe(
    "null where the broker reports no value (e.g. metrics collection off)",
  ),
  vhosts: z.array(z.string()),
  users: z.array(z.object({ name: z.string(), tags: z.array(z.string()) }))
    .nullable().describe(
      "null when the API user lacks the administrator tag (listing users needs it)",
    ),
  fetchedAt: z.string(),
});

const CheckSchema = z.object({
  name: z.string(),
  ok: z.boolean(),
  reason: z.string().nullable(),
});

const HealthSchema = z.object({
  url: z.string(),
  healthy: z.boolean(),
  checks: z.array(CheckSchema),
  failed: z.array(z.string()),
  checkedAt: z.string(),
});

const ChangeSchema = z.object({
  action: z.enum(["create", "update", "delete", "conflict"]),
  kind: z.enum([
    "vhost",
    "user",
    "permission",
    "policy",
    "exchange",
    "queue",
    "binding",
  ]),
  id: z.string(),
  detail: z.array(z.string()),
});

/** One difference between the declared state and the broker. */
export type Change = z.infer<typeof ChangeSchema>;

const PlanSchema = z.object({
  url: z.string(),
  inSync: z.boolean().describe("True when there is nothing to change."),
  changes: z.array(ChangeSchema),
  conflicts: z.array(ChangeSchema),
  unchanged: z.number(),
  unmanaged: z.object({
    users: z.array(z.string()),
    vhosts: z.array(z.string()),
  }).describe(
    "Users and virtual hosts on the broker that the definition neither declares nor lists as absent.",
  ),
  plannedAt: z.string(),
});

const ApplySchema = z.object({
  url: z.string(),
  status: z.enum(["unchanged", "changed", "conflict", "failed"]),
  applied: z.array(ChangeSchema),
  conflicts: z.array(ChangeSchema),
  error: z.string().nullable(),
  unmanaged: z.object({
    users: z.array(z.string()),
    vhosts: z.array(z.string()),
  }),
  appliedAt: z.string(),
});

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/** A raw HTTP answer from the management API. */
export interface HttpResponse {
  status: number;
  body: string;
}

/**
 * Sends one request to the management API. `path` starts after `/api`, with
 * every name segment already percent-encoded.
 */
export type Transport = (
  method: "GET" | "PUT" | "POST" | "DELETE",
  path: string,
  body?: unknown,
) => Promise<HttpResponse>;

/** Base URL without a trailing slash or `/api`. */
export function baseUrl(url: string): string {
  return url.replace(/\/+$/, "").replace(/\/api$/, "");
}

function nodeTransport(g: GlobalArgs): Transport {
  if (!g.password || g.password.includes("${{")) {
    throw new Error(
      "RabbitMQ password is missing or an unresolved ${{ }} expression",
    );
  }
  const base = baseUrl(g.url);
  const auth = "Basic " +
    Buffer.from(`${g.username}:${g.password}`, "utf8").toString("base64");
  const timeoutMs = g.timeoutSeconds * 1000;
  return (method, path, body) => {
    const url = new URL(base + "/api" + path);
    const secure = url.protocol === "https:";
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const headers: Record<string, string> = {
      Authorization: auth,
      Accept: "application/json",
    };
    if (payload !== undefined) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = String(Buffer.byteLength(payload));
    }
    // URL keeps the brackets of an IPv6 literal; the request needs it bare.
    const host = url.hostname.replace(/^\[(.*)\]$/, "$1");
    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (f: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        f();
      };
      const req = (secure ? https : http).request({
        hostname: host,
        port: url.port ? parseInt(url.port, 10) : (secure ? 443 : 80),
        path: url.pathname + url.search,
        method,
        headers,
        ...(secure
          ? {
            // SNI carries host names only, never an address.
            ...(isIP(host) ? {} : { servername: host }),
            rejectUnauthorized: !g.skipTlsVerify,
            ...(g.caCert ? { ca: g.caCert } : {}),
          }
          : {}),
      }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c as Buffer));
        res.on("end", () =>
          done(() =>
            resolve({
              status: res.statusCode ?? 0,
              body: Buffer.concat(chunks).toString("utf8"),
            })
          ));
        res.on("error", (e) => done(() => reject(e)));
      });
      // A deadline for the whole request, not just an idle socket: a server
      // that trickles bytes must not hold the method forever.
      const deadline = setTimeout(
        () => req.destroy(new Error(`timed out after ${g.timeoutSeconds} s`)),
        timeoutMs,
      );
      req.on(
        "error",
        (e) =>
          done(() =>
            reject(new Error(`RabbitMQ ${method} ${path}: ${e.message}`))
          ),
      );
      if (payload !== undefined) req.write(payload);
      req.end();
    });
  };
}

type Json = Record<string, unknown>;

function reasonOf(body: string): string {
  try {
    const j = JSON.parse(body) as Json;
    const r = j.reason ?? j.error;
    if (typeof r === "string" && r) return r;
  } catch {
    // not JSON
  }
  return body.slice(0, 300);
}

/** Thin wrapper over a Transport that maps HTTP statuses to results. */
export class Api {
  constructor(private t: Transport) {}

  private fail(method: string, path: string, r: HttpResponse): never {
    const hint = r.status === 401
      ? " (wrong username or password)"
      : r.status === 403
      ? " (the user lacks the tag or permission this needs)"
      : "";
    throw new Error(
      `RabbitMQ ${method} /api${path} -> HTTP ${r.status}${hint}: ${
        reasonOf(r.body)
      }`,
    );
  }

  /** GET; null on 404. */
  async get<T = Json>(path: string): Promise<T | null> {
    const r = await this.t("GET", path);
    if (r.status === 404) return null;
    if (r.status !== 200) this.fail("GET", path, r);
    try {
      return JSON.parse(r.body) as T;
    } catch {
      throw new Error(`RabbitMQ GET /api${path}: answer is not JSON`);
    }
  }

  /** GET; null on 404, "forbidden" on 403 (the user lacks the tag). */
  async getUnlessForbidden<T = Json>(
    path: string,
  ): Promise<T | null | "forbidden"> {
    const r = await this.t("GET", path);
    if (r.status === 403) return "forbidden";
    if (r.status === 404) return null;
    if (r.status !== 200) this.fail("GET", path, r);
    try {
      return JSON.parse(r.body) as T;
    } catch {
      throw new Error(`RabbitMQ GET /api${path}: answer is not JSON`);
    }
  }

  /** GET of a health check: 200 is ok, 503 a failed check. */
  async check(path: string): Promise<{ ok: boolean; reason: string | null }> {
    const r = await this.t("GET", path);
    if (r.status === 200) return { ok: true, reason: null };
    if (r.status === 503) return { ok: false, reason: reasonOf(r.body) };
    // Bad credentials are the caller's problem, not the broker's health.
    if (r.status === 401 || r.status === 403) this.fail("GET", path, r);
    // Anything else (a check this broker version lacks, a 500) is a failed
    // check, recorded like the others.
    return { ok: false, reason: `HTTP ${r.status}: ${reasonOf(r.body)}` };
  }

  async put(path: string, body: unknown): Promise<void> {
    const r = await this.t("PUT", path, body);
    if (r.status !== 201 && r.status !== 204) this.fail("PUT", path, r);
  }

  async post(path: string, body: unknown): Promise<void> {
    const r = await this.t("POST", path, body);
    if (r.status !== 201 && r.status !== 204) this.fail("POST", path, r);
  }

  /** DELETE; a 404 counts as done. */
  async del(path: string): Promise<void> {
    const r = await this.t("DELETE", path);
    if (r.status !== 204 && r.status !== 200 && r.status !== 404) {
      this.fail("DELETE", path, r);
    }
  }
}

const enc = encodeURIComponent;

// ---------------------------------------------------------------------------
// Comparison helpers
// ---------------------------------------------------------------------------

/** JSON with object keys sorted, for order-independent comparison. */
export function stable(v: unknown): string {
  if (Array.isArray(v)) return "[" + v.map(stable).join(",") + "]";
  if (v && typeof v === "object") {
    const o = v as Json;
    return "{" +
      Object.keys(o).sort().map((k) => JSON.stringify(k) + ":" + stable(o[k]))
        .join(",") +
      "}";
  }
  return JSON.stringify(v ?? null);
}

/** Tags from the API (array, or a comma list on old brokers), sorted. */
export function normTags(v: unknown): string[] {
  const list = Array.isArray(v)
    ? v.map(String)
    : typeof v === "string"
    ? v.split(",")
    : [];
  return [...new Set(list.map((s) => s.trim()).filter(Boolean))].sort();
}

const HASHES: Record<string, string> = {
  rabbit_password_hashing_sha256: "sha256",
  rabbit_password_hashing_sha512: "sha512",
  rabbit_password_hashing_md5: "md5",
};

/**
 * Whether `password` matches a stored RabbitMQ password hash:
 * base64(salt[4] + H(salt[4] + password)). Returns null when the algorithm is
 * unknown or the hash is malformed, so the caller can set the password.
 */
export function passwordMatches(
  password: string,
  passwordHash: string,
  algorithm: string,
): boolean | null {
  const h = HASHES[algorithm];
  if (!h || !passwordHash) return null;
  const raw = Buffer.from(passwordHash, "base64");
  if (raw.length <= 4) return null;
  const salt = raw.subarray(0, 4);
  const digest = createHash(h).update(
    Buffer.concat([salt, Buffer.from(password, "utf8")]),
  ).digest();
  return Buffer.compare(digest, raw.subarray(4)) === 0;
}

function diff(
  pairs: Array<[string, unknown, unknown]>,
): string[] {
  const out: string[] = [];
  for (const [field, have, want] of pairs) {
    if (stable(have) !== stable(want)) {
      out.push(`${field}: ${stable(have)} -> ${stable(want)}`);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

interface Step extends Change {
  run?: () => Promise<void>;
}

/** The plan for one declared state: changes in the order they must run. */
export interface Plan {
  changes: Step[];
  conflicts: Change[];
  unchanged: number;
  unmanaged: { users: string[]; vhosts: string[] };
}

/** Identity of a binding: everything that tells two bindings apart. */
function bindingKey(b: z.infer<typeof BindingSchema>): string {
  return `${b.vhost}/${b.source}->${b.destinationType}:${b.destination}` +
    (b.routingKey ? ` [${b.routingKey}]` : "") +
    (Object.keys(b.arguments).length ? ` ${stable(b.arguments)}` : "");
}

/** Refuses a declared state that contradicts itself or would lock swamp out. */
export function validateState(g: GlobalArgs): void {
  const errors: string[] = [];
  const dupes = (what: string, keys: string[]) => {
    const seen = new Set<string>();
    for (const k of keys) {
      if (seen.has(k)) errors.push(`${what} ${k} is declared twice`);
      seen.add(k);
    }
  };
  dupes("vhost", g.vhosts.map((v) => v.name));
  dupes("user", g.users.map((u) => u.name));
  dupes("permission", g.permissions.map((p) => `${p.user}@${p.vhost}`));
  dupes("policy", g.policies.map((p) => `${p.vhost}/${p.name}`));
  dupes("exchange", g.exchanges.map((e) => `${e.vhost}/${e.name}`));
  dupes("queue", g.queues.map((q) => `${q.vhost}/${q.name}`));
  dupes("binding", g.bindings.map(bindingKey));

  const both = (what: string, declared: string[], absent: string[]) => {
    const a = new Set(absent);
    for (const k of declared) {
      if (a.has(k)) errors.push(`${what} ${k} is both declared and absent`);
    }
  };
  both(
    "permission",
    g.permissions.map((p) => `${p.user}@${p.vhost}`),
    g.absentPermissions.map((p) => `${p.user}@${p.vhost}`),
  );
  both(
    "exchange",
    g.exchanges.map((e) => `${e.vhost}/${e.name}`),
    g.absentExchanges.map((e) => `${e.vhost}/${e.name}`),
  );
  both(
    "queue",
    g.queues.map((q) => `${q.vhost}/${q.name}`),
    g.absentQueues.map((q) => `${q.vhost}/${q.name}`),
  );
  both("binding", g.bindings.map(bindingKey), g.absentBindings.map(bindingKey));
  for (const u of g.users) {
    if (u.password?.includes("${{")) {
      errors.push(
        `user ${u.name}: password is an unresolved \${{ }} expression`,
      );
    }
  }
  if (g.absentPermissions.some((p) => p.user === g.username)) {
    errors.push(
      `absentPermissions revokes a permission of ${g.username}, the user this behavior connects as`,
    );
  }

  const absentU = new Set(g.absentUsers);
  const absentV = new Set(g.absentVhosts);
  const absentP = new Set(g.absentPolicies.map((p) => `${p.vhost}/${p.name}`));
  for (const u of g.users) {
    if (absentU.has(u.name)) {
      errors.push(`user ${u.name} is both declared and in absentUsers`);
    }
  }
  if (absentU.has(g.username)) {
    errors.push(
      `absentUsers lists ${g.username}, the user this behavior connects as`,
    );
  }
  const self = g.users.find((u) => u.name === g.username);
  if (self && !self.tags.includes("administrator")) {
    errors.push(
      `user ${g.username} (the user this behavior connects as) must keep the administrator tag`,
    );
  }
  if (self?.password !== undefined && self.password !== g.password) {
    errors.push(
      `user ${g.username} (the user this behavior connects as) declares a different password than the one it connects with. Rotate it out of band (rabbitmqctl change_password), then update both`,
    );
  }
  for (const v of g.vhosts) {
    if (absentV.has(v.name)) {
      errors.push(`vhost ${v.name} is both declared and in absentVhosts`);
    }
  }
  for (const p of g.policies) {
    if (absentP.has(`${p.vhost}/${p.name}`)) {
      errors.push(
        `policy ${p.vhost}/${p.name} is both declared and in absentPolicies`,
      );
    }
  }
  const usesVhost: Array<[string, string]> = [
    ...g.permissions.map((p) => [`permission ${p.user}@${p.vhost}`, p.vhost]),
    ...g.policies.map((p) => [`policy ${p.vhost}/${p.name}`, p.vhost]),
    ...g.exchanges.map((e) => [`exchange ${e.vhost}/${e.name}`, e.vhost]),
    ...g.queues.map((q) => [`queue ${q.vhost}/${q.name}`, q.vhost]),
    ...g.bindings.map((b) => [
      `binding ${b.vhost}/${b.source}->${b.destination}`,
      b.vhost,
    ]),
  ] as Array<[string, string]>;
  for (const [what, vhost] of usesVhost) {
    if (absentV.has(vhost)) {
      errors.push(`${what} is in vhost ${vhost}, which is in absentVhosts`);
    }
  }
  for (const p of g.permissions) {
    if (absentU.has(p.user)) {
      errors.push(
        `permission ${p.user}@${p.vhost} is for a user in absentUsers`,
      );
    }
  }
  for (const q of g.queues) {
    if (q.type !== "classic" && (!q.durable || q.autoDelete)) {
      errors.push(
        `queue ${q.vhost}/${q.name}: ${q.type} queues must be durable and not autoDelete`,
      );
    }
    if ("x-queue-type" in q.arguments) {
      errors.push(
        `queue ${q.vhost}/${q.name}: set the queue type with type, not arguments.x-queue-type`,
      );
    }
  }
  if (errors.length) {
    throw new Error("Invalid RabbitMQ state:\n- " + errors.join("\n- "));
  }
}

/**
 * Compares the declared state with the broker. Reads only; the returned
 * changes carry the calls that make them.
 */
export async function makePlan(api: Api, g: GlobalArgs): Promise<Plan> {
  validateState(g);
  const changes: Step[] = [];
  const conflicts: Change[] = [];
  let unchanged = 0;

  // Only declared vhost fields are managed. An update PUT re-sends the
  // broker's current value for every field left out, so nothing undeclared
  // is reset.
  for (const v of g.vhosts) {
    const path = `/vhosts/${enc(v.name)}`;
    const have = await api.get(path);
    if (!have) {
      const body: Json = {};
      if (v.description !== undefined) body.description = v.description;
      if (v.tags !== undefined) body.tags = normTags(v.tags).join(",");
      if (v.defaultQueueType) body.default_queue_type = v.defaultQueueType;
      changes.push({
        action: "create",
        kind: "vhost",
        id: v.name,
        detail: [],
        run: () => api.put(path, body),
      });
      continue;
    }
    const meta = (have.metadata ?? {}) as Json;
    const haveDesc = String(have.description ?? meta.description ?? "");
    const haveTags = normTags(have.tags ?? meta.tags);
    let haveDqt = str(have.default_queue_type) ??
      str(meta.default_queue_type);
    if (haveDqt === "undefined") haveDqt = null;
    const pairs: Array<[string, unknown, unknown]> = [];
    if (v.description !== undefined) {
      pairs.push(["description", haveDesc, v.description]);
    }
    if (v.tags !== undefined) pairs.push(["tags", haveTags, normTags(v.tags)]);
    if (v.defaultQueueType) {
      pairs.push(["defaultQueueType", haveDqt, v.defaultQueueType]);
    }
    const d = diff(pairs);
    if (d.length) {
      const body: Json = {
        description: v.description ?? haveDesc,
        tags: (v.tags !== undefined ? normTags(v.tags) : haveTags).join(","),
      };
      const dqt = v.defaultQueueType ?? haveDqt;
      if (dqt) body.default_queue_type = dqt;
      changes.push({
        action: "update",
        kind: "vhost",
        id: v.name,
        detail: d,
        run: () => api.put(path, body),
      });
    } else unchanged++;
  }

  // RabbitMQ 4.x leaves password_hash out of GET /api/users/{name} (it sends
  // has_password instead); the definitions export, which needs the
  // administrator tag, still carries it. Read once, only when needed.
  let exported: Map<string, { hash: string; algo: string }> | null | undefined;
  const storedHash = async (name: string, have: Json) => {
    const own = str(have.password_hash);
    const ownAlgo = str(have.hashing_algorithm);
    if (own && ownAlgo) return { hash: own, algo: ownAlgo };
    if (exported === undefined) {
      const defs = await api.getUnlessForbidden<Json>("/definitions");
      exported = defs === "forbidden" || defs === null ? null : new Map(
        ((defs.users ?? []) as Json[]).map((x) => [String(x.name), {
          hash: String(x.password_hash ?? ""),
          algo: String(x.hashing_algorithm ?? ""),
        }]),
      );
    }
    // A hash is only usable with its algorithm: re-sending an empty
    // hashing_algorithm would leave the user unable to log in.
    const e = exported?.get(name);
    return e && e.hash && e.algo ? e : null;
  };

  for (const u of g.users) {
    const path = `/users/${enc(u.name)}`;
    const have = await api.get(path);
    const tags = normTags(u.tags);
    if (!have) {
      const body: Json = { tags: tags.join(",") };
      if (u.password !== undefined) body.password = u.password;
      changes.push({
        action: "create",
        kind: "user",
        id: u.name,
        detail: u.password === undefined ? ["no password"] : [],
        run: () => api.put(path, body),
      });
      continue;
    }
    const d = diff([["tags", normTags(have.tags), tags]]);
    // Passwordless only when the broker says so: has_password false (4.x),
    // or an explicitly empty password_hash (3.x). Anything else, including a
    // record missing both, counts as having a password, so a tag change never
    // sends a PUT that would clear it.
    const hasPassword = !(have.has_password === false ||
      ("password_hash" in have && have.password_hash === ""));
    const stored = hasPassword || u.password !== undefined
      ? await storedHash(u.name, have)
      : null;
    let setPassword = false;
    if (u.password !== undefined) {
      const m = stored
        ? passwordMatches(u.password, stored.hash, stored.algo)
        : hasPassword
        ? null
        : false;
      if (m !== true) {
        setPassword = true;
        d.push(
          m === null ? "password: unverifiable, set" : "password: changed",
        );
      }
    }
    if (d.length) {
      const body: Json = { tags: tags.join(",") };
      if (setPassword) body.password = u.password;
      else if (stored) {
        body.password_hash = stored.hash;
        body.hashing_algorithm = stored.algo;
      } else if (hasPassword) {
        // A PUT without the password or its hash would leave the user with
        // no password at all, so refuse instead.
        throw new Error(
          `user ${u.name}: cannot change its tags without its password hash, which only the definitions export (administrator tag) returns; declare its password or connect as an administrator`,
        );
      }
      changes.push({
        action: "update",
        kind: "user",
        id: u.name,
        detail: d,
        run: () => api.put(path, body),
      });
    } else unchanged++;
  }

  for (const p of g.permissions) {
    const path = `/permissions/${enc(p.vhost)}/${enc(p.user)}`;
    const have = await api.get(path);
    const body = { configure: p.configure, write: p.write, read: p.read };
    const id = `${p.user}@${p.vhost}`;
    if (!have) {
      changes.push({
        action: "create",
        kind: "permission",
        id,
        detail: [],
        run: () => api.put(path, body),
      });
      continue;
    }
    const d = diff([
      ["configure", have.configure, p.configure],
      ["write", have.write, p.write],
      ["read", have.read, p.read],
    ]);
    if (d.length) {
      changes.push({
        action: "update",
        kind: "permission",
        id,
        detail: d,
        run: () => api.put(path, body),
      });
    } else unchanged++;
  }

  for (const p of g.policies) {
    const path = `/policies/${enc(p.vhost)}/${enc(p.name)}`;
    const have = await api.get(path);
    const body = {
      pattern: p.pattern,
      "apply-to": p.applyTo,
      definition: p.definition,
      priority: p.priority,
    };
    const id = `${p.vhost}/${p.name}`;
    if (!have) {
      changes.push({
        action: "create",
        kind: "policy",
        id,
        detail: [],
        run: () => api.put(path, body),
      });
      continue;
    }
    const d = diff([
      ["pattern", have.pattern, p.pattern],
      ["applyTo", have["apply-to"], p.applyTo],
      ["definition", have.definition, p.definition],
      ["priority", have.priority, p.priority],
    ]);
    if (d.length) {
      changes.push({
        action: "update",
        kind: "policy",
        id,
        detail: d,
        run: () => api.put(path, body),
      });
    } else unchanged++;
  }

  for (const e of g.exchanges) {
    const path = `/exchanges/${enc(e.vhost)}/${enc(e.name)}`;
    const have = await api.get(path);
    const id = `${e.vhost}/${e.name}`;
    if (!have) {
      const body = {
        type: e.type,
        durable: e.durable,
        auto_delete: e.autoDelete,
        internal: e.internal,
        arguments: e.arguments,
      };
      changes.push({
        action: "create",
        kind: "exchange",
        id,
        detail: [],
        run: () => api.put(path, body),
      });
      continue;
    }
    const d = diff([
      ["type", have.type, e.type],
      ["durable", have.durable, e.durable],
      ["autoDelete", have.auto_delete, e.autoDelete],
      ["internal", have.internal, e.internal],
      ["arguments", have.arguments ?? {}, e.arguments],
    ]);
    if (d.length) {
      conflicts.push({ action: "conflict", kind: "exchange", id, detail: d });
    } else unchanged++;
  }

  for (const q of g.queues) {
    const path = `/queues/${enc(q.vhost)}/${enc(q.name)}`;
    const have = await api.get(path);
    const id = `${q.vhost}/${q.name}`;
    if (!have) {
      const body = {
        durable: q.durable,
        auto_delete: q.autoDelete,
        arguments: { ...q.arguments, "x-queue-type": q.type },
      };
      changes.push({
        action: "create",
        kind: "queue",
        id,
        detail: [],
        run: () => api.put(path, body),
      });
      continue;
    }
    const haveArgs = { ...((have.arguments ?? {}) as Json) };
    delete haveArgs["x-queue-type"];
    const d = diff([
      ["type", have.type ?? "classic", q.type],
      ["durable", have.durable, q.durable],
      ["autoDelete", have.auto_delete, q.autoDelete],
      ["arguments", haveArgs, q.arguments],
    ]);
    if (d.length) {
      conflicts.push({ action: "conflict", kind: "queue", id, detail: d });
    } else unchanged++;
  }

  const bindingsPath = (b: z.infer<typeof BindingSchema>) =>
    `/bindings/${enc(b.vhost)}/e/${enc(b.source)}/${
      b.destinationType === "queue" ? "q" : "e"
    }/${enc(b.destination)}`;
  const findBinding = async (b: z.infer<typeof BindingSchema>) =>
    ((await api.get<Json[]>(bindingsPath(b))) ?? []).find((x) =>
      x.routing_key === b.routingKey &&
      stable(x.arguments ?? {}) === stable(b.arguments)
    );

  for (const b of g.bindings) {
    const path = bindingsPath(b);
    const found = await findBinding(b);
    const id = bindingKey(b);
    if (found) {
      unchanged++;
      continue;
    }
    changes.push({
      action: "create",
      kind: "binding",
      id,
      detail: [],
      run: () =>
        api.post(path, { routing_key: b.routingKey, arguments: b.arguments }),
    });
  }

  // Deletions, most dependent first.
  for (const b of g.absentBindings) {
    const found = await findBinding(b);
    const props = found ? str(found.properties_key) : null;
    if (props) {
      const path = `${bindingsPath(b)}/${enc(props)}`;
      changes.push({
        action: "delete",
        kind: "binding",
        id: bindingKey(b),
        detail: [],
        run: () => api.del(path),
      });
    }
  }
  for (const q of g.absentQueues) {
    const path = `/queues/${enc(q.vhost)}/${enc(q.name)}`;
    const have = await api.get(path);
    if (have) {
      const n = num(have.messages);
      changes.push({
        action: "delete",
        kind: "queue",
        id: `${q.vhost}/${q.name}`,
        detail: [
          n === null ? "deletes its messages" : `deletes its ${n} message(s)`,
        ],
        run: () => api.del(path),
      });
    }
  }
  for (const e of g.absentExchanges) {
    const path = `/exchanges/${enc(e.vhost)}/${enc(e.name)}`;
    if (await api.get(path)) {
      changes.push({
        action: "delete",
        kind: "exchange",
        id: `${e.vhost}/${e.name}`,
        detail: ["its bindings go with it"],
        run: () => api.del(path),
      });
    }
  }
  for (const p of g.absentPermissions) {
    const path = `/permissions/${enc(p.vhost)}/${enc(p.user)}`;
    if (await api.get(path)) {
      changes.push({
        action: "delete",
        kind: "permission",
        id: `${p.user}@${p.vhost}`,
        detail: [],
        run: () => api.del(path),
      });
    }
  }
  for (const p of g.absentPolicies) {
    const path = `/policies/${enc(p.vhost)}/${enc(p.name)}`;
    if (await api.get(path)) {
      changes.push({
        action: "delete",
        kind: "policy",
        id: `${p.vhost}/${p.name}`,
        detail: [],
        run: () => api.del(path),
      });
    }
  }
  for (const name of g.absentUsers) {
    const path = `/users/${enc(name)}`;
    if (await api.get(path)) {
      changes.push({
        action: "delete",
        kind: "user",
        id: name,
        detail: [],
        run: () => api.del(path),
      });
    }
  }
  for (const name of g.absentVhosts) {
    const path = `/vhosts/${enc(name)}`;
    if (await api.get(path)) {
      changes.push({
        action: "delete",
        kind: "vhost",
        id: name,
        detail: ["deletes every queue and message in it"],
        run: () => api.del(path),
      });
    }
  }

  const known = (xs: string[]) => new Set(xs);
  const allUsers = (await api.get<Json[]>("/users")) ?? [];
  const allVhosts = (await api.get<Json[]>("/vhosts")) ?? [];
  const declaredU = known([...g.users.map((u) => u.name), ...g.absentUsers]);
  const declaredV = known([...g.vhosts.map((v) => v.name), ...g.absentVhosts]);
  return {
    changes,
    conflicts,
    unchanged,
    unmanaged: {
      users: allUsers.map((u) => String(u.name)).filter((n) =>
        !declaredU.has(n)
      ).sort(),
      vhosts: allVhosts.map((v) => String(v.name)).filter((n) =>
        !declaredV.has(n)
      ).sort(),
    },
  };
}

const strip = (c: Step): Change => ({
  action: c.action,
  kind: c.kind,
  id: c.id,
  detail: c.detail,
});

// ---------------------------------------------------------------------------
// Behavior
// ---------------------------------------------------------------------------

interface Ctx {
  globalArgs: GlobalArgs;
  logger?: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<{ name: string }>;
}

function warnUnverifiable(changes: Change[], ctx: Ctx): void {
  for (const c of changes) {
    if (c.detail.includes("password: unverifiable, set")) {
      ctx.logger?.warning(
        "Password of user {user} cannot be verified (no readable hash), so it is set on every apply",
        { user: c.id },
      );
    }
  }
}

/** Test hook: methods take `_transport` to replace the HTTP client. */
type WithTransport<T> = T & { _transport?: Transport };

const num = (v: unknown): number | null =>
  typeof v === "number" && Number.isFinite(v) ? v : null;
const str = (v: unknown): string | null =>
  typeof v === "string" && v !== "" ? v : null;

function apiFor(
  args: { _transport?: Transport },
  g: GlobalArgs,
  ctx: Ctx,
  method: string,
): Api {
  ctx.logger?.info("{method} on {url} as {user}", {
    method,
    url: baseUrl(g.url),
    user: g.username,
  });
  if (new URL(g.url).protocol === "http:") {
    ctx.logger?.warning(
      "{url} is plain http: the API password crosses the network unencrypted",
      { url: baseUrl(g.url) },
    );
  } else if (g.skipTlsVerify) {
    ctx.logger?.warning(
      "skipTlsVerify is on: the broker's certificate is not checked; prefer caCert",
    );
  }
  return new Api(args._transport ?? nodeTransport(g));
}

/** The `@dodgy-cloud/rabbitmq` behavior type. */
export const behavior = {
  type: "@dodgy-cloud/rabbitmq",
  version: "2026.12.13.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    overview: {
      description:
        "Versions, listeners, node resources, object totals, virtual hosts and users",
      schema: OverviewSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    health: {
      description: "Result of the broker's health checks",
      schema: HealthSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    plan: {
      description:
        "Differences between the declared state and the broker (read-only)",
      schema: PlanSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    apply: {
      description: "Changes made by the last apply",
      schema: ApplySchema,
      lifetime: "infinite",
      garbageCollection: 50,
    },
  },
  methods: {
    overview: {
      description:
        "Record versions, listeners, node memory/disk/fd use, object totals, virtual hosts and users (read-only)",
      kind: "read",
      arguments: z.object({}),
      execute: async (args: WithTransport<Record<string, never>>, ctx: Ctx) => {
        const g = ctx.globalArgs;
        const api = apiFor(args, g, ctx, "overview");
        const o = await api.get("/overview");
        if (!o) throw new Error("RabbitMQ GET /api/overview -> 404");
        const nodes = (await api.get<Json[]>("/nodes")) ?? [];
        const vhosts = (await api.get<Json[]>("/vhosts")) ?? [];
        const users = await api.getUnlessForbidden<Json[]>("/users");
        if (users === "forbidden") {
          ctx.logger?.info(
            "Users not listed: {user} lacks the administrator tag",
            { user: g.username },
          );
        }
        const ot = (o.object_totals ?? {}) as Json;
        const qt = (o.queue_totals ?? {}) as Json;
        const data = {
          url: baseUrl(g.url),
          clusterName: str(o.cluster_name),
          node: str(o.node),
          rabbitmqVersion: str(o.rabbitmq_version) ?? str(o.product_version),
          erlangVersion: str(o.erlang_version),
          managementVersion: str(o.management_version),
          listeners: ((o.listeners ?? []) as Json[]).map((l) => ({
            node: String(l.node ?? ""),
            protocol: String(l.protocol ?? ""),
            ip: String(l.ip_address ?? ""),
            port: Number(l.port ?? 0),
          })),
          nodes: nodes.map((n) => ({
            name: String(n.name ?? ""),
            running: n.running === true,
            uptimeSeconds: num(n.uptime) === null
              ? null
              : Math.floor((n.uptime as number) / 1000),
            memUsed: num(n.mem_used),
            memLimit: num(n.mem_limit),
            memAlarm: n.mem_alarm === true,
            diskFree: num(n.disk_free),
            diskFreeLimit: num(n.disk_free_limit),
            diskFreeAlarm: n.disk_free_alarm === true,
            fdUsed: num(n.fd_used),
            fdTotal: num(n.fd_total),
          })),
          totals: {
            connections: num(ot.connections),
            channels: num(ot.channels),
            exchanges: num(ot.exchanges),
            queues: num(ot.queues),
            consumers: num(ot.consumers),
            messages: num(qt.messages),
            messagesReady: num(qt.messages_ready),
            messagesUnacknowledged: num(qt.messages_unacknowledged),
          },
          vhosts: vhosts.map((v) => String(v.name)).sort(),
          users: users === "forbidden" ? null : (users ?? []).map((u) => ({
            name: String(u.name),
            tags: normTags(u.tags),
          })).sort((a, b) => a.name.localeCompare(b.name)),
          fetchedAt: new Date().toISOString(),
        };
        ctx.logger?.info(
          "RabbitMQ {version} on {node}: {queues} queues, {connections} connections",
          {
            version: data.rabbitmqVersion,
            node: data.node,
            queues: data.totals.queues,
            connections: data.totals.connections,
          },
        );
        const h = await ctx.writeResource("overview", "overview", data);
        return { dataHandles: [h] };
      },
    },

    health: {
      description:
        "Run the broker's health checks: alarms, virtual hosts, TLS certificate expiry, listener ports",
      kind: "read",
      arguments: HealthArgsSchema,
      execute: async (args: WithTransport<HealthArgs>, ctx: Ctx) => {
        const g = ctx.globalArgs;
        const api = apiFor(args, g, ctx, "health");
        const list: Array<[string, string]> = [
          ["alarms", "/health/checks/alarms"],
          ["local-alarms", "/health/checks/local-alarms"],
          ["virtual-hosts", "/health/checks/virtual-hosts"],
          ["node-is-quorum-critical", "/health/checks/node-is-quorum-critical"],
        ];
        if (args.certificateExpiryDays > 0) {
          list.push([
            `certificate-expiration-${args.certificateExpiryDays}d`,
            `/health/checks/certificate-expiration/${args.certificateExpiryDays}/days`,
          ]);
        }
        for (const p of args.ports) {
          list.push([
            `port-listener-${p}`,
            `/health/checks/port-listener/${p}`,
          ]);
        }
        const checks = [];
        for (const [name, path] of list) {
          checks.push({ name, ...(await api.check(path)) });
        }
        const failed = checks.filter((c) => !c.ok).map((c) => c.name);
        const data = {
          url: baseUrl(g.url),
          healthy: failed.length === 0,
          checks,
          failed,
          checkedAt: new Date().toISOString(),
        };
        if (failed.length) {
          ctx.logger?.warning(
            "{failed} of {total} health check(s) failed: {names}",
            {
              failed: failed.length,
              total: checks.length,
              names: failed.join(", "),
            },
          );
        } else {
          ctx.logger?.info("All {total} health checks passed", {
            total: checks.length,
          });
        }
        const h = await ctx.writeResource("health", "health", data);
        if (failed.length && args.failOnUnhealthy) {
          throw new Error(
            "RabbitMQ health checks failed: " +
              checks.filter((c) => !c.ok).map((c) => `${c.name} (${c.reason})`)
                .join("; "),
          );
        }
        return { dataHandles: [h] };
      },
    },

    plan: {
      description:
        "Compare the declared virtual hosts, users, permissions, policies, exchanges, queues and bindings with the broker; changes nothing",
      kind: "read",
      arguments: z.object({}),
      execute: async (args: WithTransport<Record<string, never>>, ctx: Ctx) => {
        const g = ctx.globalArgs;
        const plan = await makePlan(apiFor(args, g, ctx, "plan"), g);
        const data = {
          url: baseUrl(g.url),
          inSync: plan.changes.length === 0 && plan.conflicts.length === 0,
          changes: plan.changes.map(strip),
          conflicts: plan.conflicts,
          unchanged: plan.unchanged,
          unmanaged: plan.unmanaged,
          plannedAt: new Date().toISOString(),
        };
        warnUnverifiable(plan.changes, ctx);
        ctx.logger?.info(
          "{changes} change(s), {conflicts} conflict(s), {unchanged} unchanged",
          {
            changes: plan.changes.length,
            conflicts: plan.conflicts.length,
            unchanged: plan.unchanged,
          },
        );
        const h = await ctx.writeResource("plan", "plan", data);
        return { dataHandles: [h] };
      },
    },

    apply: {
      description:
        "Make the broker match the declared state (creates, updates, and deletes only what absent* lists); refuses to start while an exchange or queue conflicts",
      arguments: z.object({}),
      execute: async (args: WithTransport<Record<string, never>>, ctx: Ctx) => {
        const g = ctx.globalArgs;
        const plan = await makePlan(apiFor(args, g, ctx, "apply"), g);
        const record = (
          status: "unchanged" | "changed" | "conflict" | "failed",
          applied: Change[],
          error: string | null,
        ) =>
          ctx.writeResource("apply", "apply", {
            url: baseUrl(g.url),
            status,
            applied,
            conflicts: plan.conflicts,
            error,
            unmanaged: plan.unmanaged,
            appliedAt: new Date().toISOString(),
          });

        warnUnverifiable(plan.changes, ctx);
        if (plan.conflicts.length) {
          ctx.logger?.warning(
            "{n} exchange/queue conflict(s): nothing applied",
            { n: plan.conflicts.length },
          );
          await record("conflict", [], null);
          throw new Error(
            "Nothing applied: exchanges/queues exist with other properties and cannot be redeclared:\n- " +
              plan.conflicts.map((c) =>
                `${c.kind} ${c.id}: ${c.detail.join(", ")}`
              )
                .join("\n- "),
          );
        }
        const applied: Change[] = [];
        for (const c of plan.changes) {
          try {
            await c.run!();
          } catch (e) {
            const msg = `${c.action} ${c.kind} ${c.id}: ${
              e instanceof Error ? e.message : String(e)
            }`;
            await record("failed", applied, msg);
            throw new Error(
              `Applied ${applied.length} change(s), then failed at ${msg}`,
            );
          }
          applied.push(strip(c));
          ctx.logger?.info("{action} {kind} {id}", {
            action: c.action,
            kind: c.kind,
            id: c.id,
          });
        }
        ctx.logger?.info(
          "{applied} change(s) applied, {unchanged} already as declared",
          { applied: applied.length, unchanged: plan.unchanged },
        );
        const h = await record(
          applied.length ? "changed" : "unchanged",
          applied,
          null,
        );
        return { dataHandles: [h] };
      },
    },
  },
};
