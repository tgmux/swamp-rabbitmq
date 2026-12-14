/**
 * Unit tests for @dodgy-cloud/rabbitmq. The management API is replaced by an
 * in-memory fake broker passed through `_transport`; no network calls are
 * made.
 *
 * @module
 */
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1.0.19";
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261211.92";
import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import {
  baseUrl,
  behavior,
  type GlobalArgs,
  normTags,
  passwordMatches,
  stable,
  type Transport,
  validateState,
} from "./rabbitmq.ts";

type Json = Record<string, unknown>;

function hashPassword(pw: string, salt = Buffer.from([1, 2, 3, 4])): string {
  const d = createHash("sha256").update(
    Buffer.concat([salt, Buffer.from(pw, "utf8")]),
  ).digest();
  return Buffer.concat([salt, d]).toString("base64");
}

/** A tiny in-memory RabbitMQ management API. */
class FakeBroker {
  vhosts = new Map<string, Json>([["/", {
    name: "/",
    description: "Default virtual host",
    tags: [],
    default_queue_type: "classic",
  }]]);
  users = new Map<string, Json>();
  permissions = new Map<string, Json>();
  policies = new Map<string, Json>();
  exchanges = new Map<string, Json>();
  queues = new Map<string, Json>();
  bindings: Json[] = [];
  writes: string[] = [];
  failChecks = new Map<string, string>();
  failWrite: string | null = null;
  /** RabbitMQ 4.x hides password_hash outside the definitions export. */
  hideHashes = true;
  forbidDefinitions = false;
  forbidUsers = false;
  noTotals = false;

  constructor() {
    this.addUser("admin", "s3cret", ["administrator"]);
    this.addUser("guest", "guest", ["administrator"]);
  }

  addUser(name: string, pw: string, tags: string[]): void {
    this.users.set(name, {
      name,
      tags,
      password_hash: hashPassword(pw),
      hashing_algorithm: "rabbit_password_hashing_sha256",
    });
  }

  transport: Transport = (method, path, body) => {
    const r = this.handle(method, path, body as Json | undefined);
    return Promise.resolve(r);
  };

  private ok(v: unknown) {
    return { status: 200, body: JSON.stringify(v) };
  }
  private nf() {
    return { status: 404, body: JSON.stringify({ error: "Object Not Found" }) };
  }

  private handle(method: string, path: string, body?: Json) {
    const seg = path.split("/").slice(1).map(decodeURIComponent);
    const key = seg.slice(1).join("|");
    if (method !== "GET") {
      this.writes.push(`${method} ${path}`);
      if (this.failWrite && path.startsWith(this.failWrite)) {
        return { status: 400, body: JSON.stringify({ reason: "boom" }) };
      }
    }
    const table: Record<string, Map<string, Json>> = {
      vhosts: this.vhosts,
      users: this.users,
      permissions: this.permissions,
      policies: this.policies,
      exchanges: this.exchanges,
      queues: this.queues,
    };
    if (seg[0] === "overview") {
      return this.ok({
        cluster_name: "rabbit@test",
        node: "rabbit@test",
        rabbitmq_version: "4.4.1",
        erlang_version: "28.1",
        management_version: "4.4.1",
        listeners: [{
          node: "rabbit@test",
          protocol: "amqp/ssl",
          ip_address: "::",
          port: 5671,
        }],
        object_totals: this.noTotals ? undefined : {
          connections: 2,
          channels: 3,
          exchanges: 7,
          queues: 1,
          consumers: 1,
        },
        queue_totals: this.noTotals ? undefined : {
          messages: 5,
          messages_ready: 4,
          messages_unacknowledged: 1,
        },
      });
    }
    if (seg[0] === "nodes") {
      return this.ok([{
        name: "rabbit@test",
        running: true,
        uptime: 61000,
        mem_used: 100,
        mem_limit: 1000,
        mem_alarm: false,
        disk_free: 5000,
        disk_free_limit: 1000,
        disk_free_alarm: false,
        fd_used: 10,
        fd_total: 1024,
      }]);
    }
    if (seg[0] === "health") {
      const name = seg.slice(2).join("/");
      const reason = this.failChecks.get(name);
      return reason
        ? { status: 503, body: JSON.stringify({ status: "failed", reason }) }
        : this.ok({ status: "ok" });
    }
    if (seg[0] === "bindings") {
      const [vhost, , source, t, dest, props] = seg.slice(1);
      const dtype = t === "q" ? "queue" : "exchange";
      const match = (b: Json) =>
        b.vhost === vhost && b.source === source &&
        b.destination === dest && b.destination_type === dtype;
      if (method === "GET") return this.ok(this.bindings.filter(match));
      if (method === "DELETE") {
        const before = this.bindings.length;
        this.bindings = this.bindings.filter((b) =>
          !(match(b) && b.properties_key === props)
        );
        return before === this.bindings.length
          ? this.nf()
          : { status: 204, body: "" };
      }
      this.bindings.push({
        vhost,
        source,
        destination: dest,
        destination_type: dtype,
        routing_key: body?.routing_key,
        arguments: body?.arguments ?? {},
        properties_key: `${body?.routing_key || "~"}${
          Object.keys((body?.arguments ?? {}) as Json).length ? "~args" : ""
        }`,
      });
      return { status: 201, body: "" };
    }
    if (seg[0] === "users" && seg.length === 1 && this.forbidUsers) {
      return {
        status: 403,
        body: JSON.stringify({ reason: "Not administrator user" }),
      };
    }
    if (seg[0] === "definitions") {
      if (this.forbidDefinitions) {
        return {
          status: 403,
          body: JSON.stringify({ reason: "Not administrator user" }),
        };
      }
      return this.ok({
        users: [...this.users.values()],
        vhosts: [...this.vhosts.values()],
      });
    }
    const m = table[seg[0]];
    if (!m) return this.nf();
    const view = (r: Json): Json => {
      if (seg[0] !== "users" || !this.hideHashes) return r;
      const { password_hash, ...rest } = r;
      return { ...rest, has_password: !!password_hash };
    };
    if (seg.length === 1) return this.ok([...m.values()].map(view));
    if (method === "GET") {
      return m.has(key) ? this.ok(view(m.get(key)!)) : this.nf();
    }
    if (method === "DELETE") {
      return m.delete(key) ? { status: 204, body: "" } : this.nf();
    }
    // PUT
    const rec: Json = { ...(body ?? {}) };
    if (seg[0] === "vhosts" || seg[0] === "users") rec.name = seg[1];
    if (seg[0] === "users") {
      rec.tags = normTags(rec.tags);
      if (typeof rec.password === "string") {
        rec.password_hash = hashPassword(rec.password as string);
        rec.hashing_algorithm = "rabbit_password_hashing_sha256";
        delete rec.password;
      }
    }
    if (seg[0] === "queues") {
      const args = (rec.arguments ?? {}) as Json;
      rec.type = args["x-queue-type"] ?? "classic";
    }
    const existed = m.has(key);
    m.set(key, rec);
    return { status: existed ? 204 : 201, body: "" };
  }
}

const BASE: GlobalArgs = {
  url: "https://mq.example.test:15671",
  username: "admin",
  password: "s3cret",
  skipTlsVerify: false,
  timeoutSeconds: 30,
  vhosts: [],
  users: [],
  permissions: [],
  policies: [],
  exchanges: [],
  queues: [],
  bindings: [],
  absentUsers: [],
  absentVhosts: [],
  absentPolicies: [],
  absentPermissions: [],
  absentBindings: [],
  absentExchanges: [],
  absentQueues: [],
};

function ctxFor(methodName: string, g: Partial<GlobalArgs>) {
  return createModelTestContext({
    globalArgs: { ...BASE, ...g },
    methodName,
  });
}

// deno-lint-ignore no-explicit-any
type AnyMethod = { execute: (a: any, c: any) => Promise<unknown> };

async function run(
  method: "overview" | "health" | "plan" | "apply",
  broker: FakeBroker,
  g: Partial<GlobalArgs>,
  args: Json = {},
) {
  const t = ctxFor(method, g);
  const m = behavior.methods[method] as AnyMethod;
  await m.execute({ ...args, _transport: broker.transport }, t.context);
  return t;
}

function latest(t: ReturnType<typeof ctxFor>, spec: string): Json {
  const ws = t.getWrittenResources().filter((r) => r.specName === spec);
  assert(ws.length > 0, `no ${spec} record written`);
  return ws[ws.length - 1].data as Json;
}

const APP_STATE: Partial<GlobalArgs> = {
  vhosts: [{
    name: "orders",
    description: "Order events",
    tags: ["prod"],
    defaultQueueType: "quorum",
  }],
  users: [
    { name: "admin", password: "s3cret", tags: ["administrator"] },
    { name: "orders-app", password: "app-pw", tags: [] },
  ],
  permissions: [{
    user: "orders-app",
    vhost: "orders",
    configure: "^orders\\.",
    write: ".*",
    read: ".*",
  }],
  policies: [{
    vhost: "orders",
    name: "limits",
    pattern: ".*",
    applyTo: "queues",
    definition: { "max-length": 10000 },
    priority: 0,
  }],
  exchanges: [{
    vhost: "orders",
    name: "orders.events",
    type: "topic",
    durable: true,
    autoDelete: false,
    internal: false,
    arguments: {},
  }],
  queues: [{
    vhost: "orders",
    name: "orders.created",
    type: "quorum",
    durable: true,
    autoDelete: false,
    arguments: {},
  }],
  bindings: [{
    vhost: "orders",
    source: "orders.events",
    destination: "orders.created",
    destinationType: "queue",
    routingKey: "order.created",
    arguments: {},
  }],
  absentUsers: ["guest"],
};

Deno.test("helpers: baseUrl, stable, normTags, passwordMatches", () => {
  assertEquals(baseUrl("https://h:15671/api/"), "https://h:15671");
  assertEquals(baseUrl("https://h:15671/"), "https://h:15671");
  assertEquals(
    stable({ b: 1, a: [2, { d: 1, c: 2 }] }),
    stable({ a: [2, { c: 2, d: 1 }], b: 1 }),
  );
  assertEquals(normTags("monitoring, administrator"), [
    "administrator",
    "monitoring",
  ]);
  assertEquals(normTags(["b", "a", "a"]), ["a", "b"]);
  const h = hashPassword("pw");
  assertEquals(
    passwordMatches("pw", h, "rabbit_password_hashing_sha256"),
    true,
  );
  assertEquals(
    passwordMatches("nope", h, "rabbit_password_hashing_sha256"),
    false,
  );
  assertEquals(
    passwordMatches("pw", h, "rabbit_password_hashing_unknown"),
    null,
  );
  assertEquals(
    passwordMatches("pw", "", "rabbit_password_hashing_sha256"),
    null,
  );
});

Deno.test("plan lists changes and changes nothing", async () => {
  const b = new FakeBroker();
  const t = await run("plan", b, APP_STATE);
  const p = latest(t, "plan");
  assertEquals(b.writes, []);
  assertEquals(p.inSync, false);
  const ids = (p.changes as Json[]).map((c) => `${c.action} ${c.kind} ${c.id}`);
  assertEquals(ids, [
    "create vhost orders",
    "create user orders-app",
    "create permission orders-app@orders",
    "create policy orders/limits",
    "create exchange orders/orders.events",
    "create queue orders/orders.created",
    "create binding orders/orders.events->queue:orders.created [order.created]",
    "delete user guest",
  ]);
  assertEquals(p.unchanged, 1); // admin, password verified locally
  assertEquals((p.unmanaged as Json).vhosts, ["/"]);
});

Deno.test("apply converges, and a second apply changes nothing", async () => {
  const b = new FakeBroker();
  const t1 = await run("apply", b, APP_STATE);
  assertEquals(latest(t1, "apply").status, "changed");
  assert(!b.users.has("guest"));
  assertEquals(b.queues.get("orders|orders.created")?.type, "quorum");
  assertEquals(b.vhosts.get("orders")?.default_queue_type, "quorum");
  assert(
    passwordMatches(
      "app-pw",
      String(b.users.get("orders-app")?.password_hash),
      "rabbit_password_hashing_sha256",
    ),
  );

  b.writes = [];
  const t2 = await run("apply", b, APP_STATE);
  const a = latest(t2, "apply");
  assertEquals(a.status, "unchanged");
  assertEquals(a.applied, []);
  assertEquals(b.writes, []);
});

Deno.test("a changed password or tag set updates the user; a tag change keeps the hash", async () => {
  const b = new FakeBroker();
  b.addUser("app", "old", []);
  const before = String(b.users.get("app")?.password_hash);

  const t1 = await run("plan", b, {
    users: [{ name: "app", tags: ["monitoring"] }],
  });
  const c1 = (latest(t1, "plan").changes as Json[])[0];
  assertEquals(c1.detail, ['tags: [] -> ["monitoring"]']);
  await run("apply", b, { users: [{ name: "app", tags: ["monitoring"] }] });
  assertEquals(b.users.get("app")?.password_hash, before);
  assertEquals(b.users.get("app")?.tags, ["monitoring"]);

  const t2 = await run("plan", b, {
    users: [{ name: "app", password: "new", tags: ["monitoring"] }],
  });
  assertEquals((latest(t2, "plan").changes as Json[])[0].detail, [
    "password: changed",
  ]);
  await run("apply", b, {
    users: [{ name: "app", password: "new", tags: ["monitoring"] }],
  });
  assert(
    passwordMatches(
      "new",
      String(b.users.get("app")?.password_hash),
      "rabbit_password_hashing_sha256",
    ),
  );
});

Deno.test("a queue with other properties is a conflict and apply changes nothing", async () => {
  const b = new FakeBroker();
  b.queues.set("/|jobs", {
    name: "jobs",
    type: "classic",
    durable: true,
    auto_delete: false,
    arguments: {},
  });
  const g: Partial<GlobalArgs> = {
    vhosts: [{ name: "extra", description: "", tags: [] }],
    queues: [{
      vhost: "/",
      name: "jobs",
      type: "quorum",
      durable: true,
      autoDelete: false,
      arguments: {},
    }],
  };
  const t = ctxFor("apply", g);
  await assertRejects(
    () =>
      (behavior.methods.apply as AnyMethod).execute(
        { _transport: b.transport },
        t.context,
      ),
    Error,
    "queue //jobs",
  );
  assertEquals(b.writes, []);
  const a = latest(t, "apply");
  assertEquals(a.status, "conflict");
  assertEquals((a.conflicts as Json[])[0].detail, [
    'type: "classic" -> "quorum"',
  ]);
});

Deno.test("a failing write stops apply and records what was done", async () => {
  const b = new FakeBroker();
  b.failWrite = "/permissions/";
  const t = ctxFor("apply", APP_STATE);
  await assertRejects(
    () =>
      (behavior.methods.apply as AnyMethod).execute(
        { _transport: b.transport },
        t.context,
      ),
    Error,
    "failed at create permission",
  );
  const a = latest(t, "apply");
  assertEquals(a.status, "failed");
  assertEquals((a.applied as Json[]).length, 2);
  assertStringIncludes(String(a.error), "boom");
  assert(b.users.has("guest"));
});

Deno.test("validateState refuses lockouts and contradictions", () => {
  const g = (x: Partial<GlobalArgs>) => ({ ...BASE, ...x }) as GlobalArgs;
  assertThrows(
    () => validateState(g({ absentUsers: ["admin"] })),
    Error,
    "connects as",
  );
  assertThrows(
    () => validateState(g({ users: [{ name: "admin", tags: [] }] })),
    Error,
    "administrator tag",
  );
  assertThrows(
    () =>
      validateState(
        g({
          users: [{
            name: "admin",
            password: "other",
            tags: ["administrator"],
          }],
        }),
      ),
    Error,
    "different password",
  );
  assertThrows(
    () =>
      validateState(
        g({ users: [{ name: "x", tags: [] }], absentUsers: ["x"] }),
      ),
    Error,
    "both declared",
  );
  assertThrows(
    () =>
      validateState(g({
        absentVhosts: ["old"],
        queues: [{
          vhost: "old",
          name: "q",
          type: "quorum",
          durable: true,
          autoDelete: false,
          arguments: {},
        }],
      })),
    Error,
    "in absentVhosts",
  );
  assertThrows(
    () =>
      validateState(g({
        queues: [{
          vhost: "/",
          name: "q",
          type: "quorum",
          durable: false,
          autoDelete: false,
          arguments: {},
        }],
      })),
    Error,
    "must be durable",
  );
  assertThrows(
    () =>
      validateState(
        g({
          vhosts: [{ name: "a", description: "", tags: [] }, {
            name: "a",
            description: "",
            tags: [],
          }],
        }),
      ),
    Error,
    "declared twice",
  );
});

Deno.test("overview records versions, listeners, nodes and totals", async () => {
  const b = new FakeBroker();
  const o = latest(await run("overview", b, {}), "overview");
  assertEquals(o.rabbitmqVersion, "4.4.1");
  assertEquals(o.erlangVersion, "28.1");
  assertEquals((o.listeners as Json[])[0], {
    node: "rabbit@test",
    protocol: "amqp/ssl",
    ip: "::",
    port: 5671,
  });
  assertEquals((o.nodes as Json[])[0].uptimeSeconds, 61);
  assertEquals((o.totals as Json).messagesReady, 4);
  assertEquals(o.vhosts, ["/"]);
  assertEquals((o.users as Json[]).map((u) => u.name), ["admin", "guest"]);
});

Deno.test("health records every check and fails on a failed one", async () => {
  const b = new FakeBroker();
  const ok = latest(
    await run("health", b, {}, {
      ports: [5671],
      certificateExpiryDays: 30,
      failOnUnhealthy: true,
    }),
    "health",
  );
  assertEquals(ok.healthy, true);
  assertEquals((ok.checks as Json[]).map((c) => c.name), [
    "alarms",
    "local-alarms",
    "virtual-hosts",
    "node-is-quorum-critical",
    "certificate-expiration-30d",
    "port-listener-5671",
  ]);

  b.failChecks.set("port-listener/5671", "no listener on port 5671");
  const t = ctxFor("health", {});
  await assertRejects(
    () =>
      (behavior.methods.health as AnyMethod).execute(
        {
          ports: [5671],
          certificateExpiryDays: 0,
          failOnUnhealthy: true,
          _transport: b.transport,
        },
        t.context,
      ),
    Error,
    "port-listener-5671 (no listener on port 5671)",
  );
  const bad = latest(t, "health");
  assertEquals(bad.failed, ["port-listener-5671"]);

  const soft = latest(
    await run("health", b, {}, {
      ports: [5671],
      certificateExpiryDays: 0,
      failOnUnhealthy: false,
    }),
    "health",
  );
  assertEquals(soft.healthy, false);
});

Deno.test("an HTTP 401 names the likely cause", async () => {
  const t = ctxFor("overview", {});
  const deny: Transport = () =>
    Promise.resolve({
      status: 401,
      body: '{"error":"not_authorised","reason":"Login failed"}',
    });
  await assertRejects(
    () =>
      (behavior.methods.overview as AnyMethod).execute(
        { _transport: deny },
        t.context,
      ),
    Error,
    "wrong username or password",
  );
});

Deno.test("RabbitMQ 3.x style: the hash on the user record is used, no definitions export", async () => {
  const b = new FakeBroker();
  b.hideHashes = false;
  b.forbidDefinitions = true;
  const t = await run("plan", b, {
    users: [{ name: "admin", password: "s3cret", tags: ["administrator"] }],
  });
  assertEquals(latest(t, "plan").inSync, true);
});

Deno.test("without the definitions export a password is unverifiable, and a tag-only change is refused", async () => {
  const b = new FakeBroker();
  b.forbidDefinitions = true;
  const t = await run("plan", b, {
    users: [{ name: "admin", password: "s3cret", tags: ["administrator"] }],
  });
  assertEquals((latest(t, "plan").changes as Json[])[0].detail, [
    "password: unverifiable, set",
  ]);

  b.addUser("app", "pw", []);
  const t2 = ctxFor("plan", { users: [{ name: "app", tags: ["monitoring"] }] });
  await assertRejects(
    () =>
      (behavior.methods.plan as AnyMethod).execute(
        { _transport: b.transport },
        t2.context,
      ),
    Error,
    "cannot change its tags without its password hash",
  );
  assertEquals(b.writes, []);
});

Deno.test("a passwordless user stays passwordless on a tag change", async () => {
  const b = new FakeBroker();
  b.users.set("certuser", {
    name: "certuser",
    tags: [],
    password_hash: "",
    hashing_algorithm: "rabbit_password_hashing_sha256",
  });
  await run("apply", b, {
    users: [{ name: "certuser", tags: ["monitoring"] }],
  });
  assertEquals(b.users.get("certuser")?.tags, ["monitoring"]);
  assertEquals(b.users.get("certuser")?.password_hash ?? "", "");
});

Deno.test("url must be http(s) without credentials", () => {
  const parse = (url: string) =>
    behavior.globalArguments.safeParse({ url, username: "a", password: "b" })
      .success;
  assert(parse("https://mq.example.test:15671"));
  assert(parse("http://localhost:15672/api"));
  assert(!parse("htps://mq.example.test"));
  assert(!parse("ftp://mq.example.test"));
  assert(!parse("https://u:p@mq.example.test"));
  assert(!parse("not a url"));
});

Deno.test("vhost: undeclared fields are kept, declared ones converge", async () => {
  const b = new FakeBroker();
  b.vhosts.get("/")!.tags = ["keep"];
  const t = await run("plan", b, { vhosts: [{ name: "/" }] });
  assertEquals(latest(t, "plan").inSync, true);

  await run("apply", b, {
    vhosts: [{ name: "/", defaultQueueType: "quorum" }],
  });
  const v = b.vhosts.get("/")!;
  assertEquals(v.default_queue_type, "quorum");
  assertEquals(v.description, "Default virtual host");
  assertEquals(normTags(v.tags), ["keep"]);
  assertEquals(typeof v.tags, "string"); // sent comma-joined, like user tags

  b.writes = [];
  await run("apply", b, {
    vhosts: [{ name: "/", defaultQueueType: "quorum" }],
  });
  assertEquals(b.writes, []);
});

Deno.test("absent bindings, queues, exchanges and permissions are deleted", async () => {
  const b = new FakeBroker();
  await run("apply", b, APP_STATE);
  b.writes = [];
  const t = await run("apply", b, {
    ...APP_STATE,
    bindings: [],
    queues: [],
    exchanges: [],
    permissions: [],
    absentBindings: [{
      vhost: "orders",
      source: "orders.events",
      destination: "orders.created",
      destinationType: "queue",
      routingKey: "order.created",
      arguments: {},
    }],
    absentQueues: [{ vhost: "orders", name: "orders.created" }],
    absentExchanges: [{ vhost: "orders", name: "orders.events" }],
    absentPermissions: [{ user: "orders-app", vhost: "orders" }],
  });
  const ids = (latest(t, "apply").applied as Json[]).map((c) =>
    `${c.action} ${c.kind}`
  );
  assertEquals(ids, [
    "delete binding",
    "delete queue",
    "delete exchange",
    "delete permission",
  ]);
  assertEquals(b.bindings, []);
  assert(!b.queues.has("orders|orders.created"));
  assert(!b.permissions.has("orders|orders-app"));
});

Deno.test("validateState: unresolved user passwords and declared-and-absent objects", () => {
  const g = (x: Partial<GlobalArgs>) => ({ ...BASE, ...x }) as GlobalArgs;
  assertThrows(
    () =>
      validateState(g({
        users: [{ name: "app", password: "${{ vault.get(x, y) }}", tags: [] }],
      })),
    Error,
    "unresolved",
  );
  assertThrows(
    () =>
      validateState(g({
        queues: [{
          vhost: "/",
          name: "q",
          type: "quorum",
          durable: true,
          autoDelete: false,
          arguments: {},
        }],
        absentQueues: [{ vhost: "/", name: "q" }],
      })),
    Error,
    "both declared and absent",
  );
  assertThrows(
    () =>
      validateState(g({ absentPermissions: [{ user: "admin", vhost: "/" }] })),
    Error,
    "connects as",
  );
});

Deno.test("a user record with neither has_password nor a hash is treated as having a password", async () => {
  const b = new FakeBroker();
  b.addUser("app", "pw", []);
  // A broker answer with both fields missing; the export still has the hash.
  const inner = b.transport;
  const t1: Transport = async (m, path, body) => {
    const r = await inner(m, path, body);
    if (m === "GET" && path === "/users/app") {
      const j = JSON.parse(r.body);
      delete j.has_password;
      return { status: 200, body: JSON.stringify(j) };
    }
    return r;
  };
  const before = String(b.users.get("app")?.password_hash);
  const t = ctxFor("apply", { users: [{ name: "app", tags: ["monitoring"] }] });
  await (behavior.methods.apply as AnyMethod).execute(
    { _transport: t1 },
    t.context,
  );
  assertEquals(b.users.get("app")?.password_hash, before);

  // With no algorithm in the export, the hash cannot be re-sent: refuse.
  b.users.get("app")!.hashing_algorithm = "";
  const t2 = ctxFor("plan", {
    users: [{ name: "app", tags: ["management"] }],
  });
  await assertRejects(
    () =>
      (behavior.methods.plan as AnyMethod).execute(
        { _transport: t1 },
        t2.context,
      ),
    Error,
    "cannot change its tags",
  );
});

Deno.test("health records an unexpected status as a failed check instead of aborting", async () => {
  const b = new FakeBroker();
  const inner = b.transport;
  const t404: Transport = (m, path, body) =>
    path.includes("node-is-quorum-critical")
      ? Promise.resolve({ status: 404, body: '{"error":"Object Not Found"}' })
      : inner(m, path, body);
  const t = ctxFor("health", {});
  await (behavior.methods.health as AnyMethod).execute(
    {
      ports: [],
      certificateExpiryDays: 0,
      failOnUnhealthy: false,
      _transport: t404,
    },
    t.context,
  );
  const h = latest(t, "health");
  assertEquals(h.failed, ["node-is-quorum-critical"]);
  assertStringIncludes(String((h.checks as Json[])[3].reason), "HTTP 404");
});

Deno.test("overview without administrator: users null; missing totals are null, not 0", async () => {
  const b = new FakeBroker();
  b.forbidUsers = true;
  b.noTotals = true;
  const o = latest(await run("overview", b, {}), "overview");
  assertEquals(o.users, null);
  assertEquals((o.totals as Json).queues, null);
  assertEquals((o.totals as Json).messages, null);
});
