# @dodgy-cloud/rabbitmq

A swamp behavior that manages a RabbitMQ broker through its management HTTP API.
You declare what the broker should contain (virtual hosts, users, permissions,
policies, exchanges, queues and bindings) in the behavior definition. `plan`
shows what differs without changing anything, and `apply` makes the broker
match. Both are idempotent: once `apply` has run, the next `plan` is in sync and
the next `apply` sends no writes at all.

It also records an `overview` of the broker (versions, listeners, node memory,
disk and file descriptors, object and message totals, virtual hosts and users),
and runs the broker's own `health` checks.

Needs the `rabbitmq_management` plugin (RabbitMQ 3.x or 4.x).

## Methods

| Method     | Changes the broker | Needs tag                                        | Writes                             |
| ---------- | ------------------ | ------------------------------------------------ | ---------------------------------- |
| `overview` | no                 | `monitoring` (`administrator` to list users too) | `overview`                         |
| `health`   | no                 | `monitoring`                                     | `health` (fails on a failed check) |
| `plan`     | no                 | `administrator`                                  | `plan`                             |
| `apply`    | yes                | `administrator`                                  | `apply`                            |

`plan` needs `administrator` because RabbitMQ only lets administrators read
users and permissions.

## Usage

Create one behavior per broker. Passwords come from a vault; never put them in
the definition as plain text:

```yaml
type: "@dodgy-cloud/rabbitmq"
name: mq-prod
globalArguments:
  url: https://mq.example.com:15671
  username: admin
  password: ${{ vault.get(prod, RABBITMQ_ADMIN_PASSWORD) }}
  # PEM of a private CA that signed the broker's certificate (optional).
  caCert: ${{ vault.get(prod, INTERNAL_CA_CERT) }}
  vhosts:
    - name: orders
      description: Order events
      defaultQueueType: quorum
  users:
    - name: admin
      password: ${{ vault.get(prod, RABBITMQ_ADMIN_PASSWORD) }}
      tags: [administrator]
    - name: orders-app
      password: ${{ vault.get(prod, RABBITMQ_ORDERS_APP_PASSWORD) }}
  permissions:
    - user: admin
      vhost: orders
    - user: orders-app
      vhost: orders
      configure: '^orders\.'
  policies:
    - vhost: orders
      name: limits
      pattern: ".*"
      applyTo: queues
      definition: { max-length: 100000, overflow: reject-publish }
  exchanges:
    - vhost: orders
      name: orders.events
      type: topic
  queues:
    - vhost: orders
      name: orders.created
      type: quorum
  bindings:
    - vhost: orders
      source: orders.events
      destination: orders.created
      routingKey: order.created
  absentUsers: [guest]
```

```sh
swamp behavior run mq-prod plan      # what would change; changes nothing
swamp behavior run mq-prod apply     # make it so
swamp behavior run mq-prod health --input 'ports:json=[5671,15671]'
swamp behavior run mq-prod overview
```

Read the results from data:

```sh
swamp data query 'behavior("mq-prod") && name == "plan"' --select content
```

or wire them into a workflow, for example
`${{ data.latest("mq-prod", "plan").attributes.inSync }}`.

## What `plan` and `apply` do

Changes run in this order: virtual hosts, users, permissions, policies,
exchanges, queues, bindings, then deletions of `absentBindings`, `absentQueues`,
`absentExchanges`, `absentPermissions`, `absentPolicies`, `absentUsers` and
`absentVhosts`.

- **Nothing is removed unless you list it.** Objects on the broker that the
  definition doesn't mention are left alone. `plan` and `apply` list users and
  virtual hosts that are neither declared nor listed as absent under
  `unmanaged`, so you can spot drift. Deleting a virtual host deletes every
  queue and message in it; deleting a queue deletes its messages. To move a
  binding to a new routing key, declare the new one and list the old one in
  `absentBindings`.
- **Undeclared fields are kept.** A virtual host declared with only a name is
  left as it is; its description, tags and default queue type change only when
  you declare them.
- **Passwords are never rewritten needlessly.** A declared password is checked
  against the broker's stored hash locally: salted SHA-256, SHA-512 or MD5, as
  RabbitMQ stores them. RabbitMQ 4.x returns the hash only in the definitions
  export. When no hash can be read, `plan` reports the password as
  `unverifiable`, logs a warning, and `apply` sets it.
- **A user left without a password keeps the one it has.** A tag change on such
  a user re-sends the stored hash. If the hash can't be read, the method refuses
  instead of wiping the password.
- **Exchanges and queues are never redeclared.** RabbitMQ can't change an
  existing exchange's or queue's type, durability or arguments. A mismatch is a
  `conflict`, and `apply` changes nothing while any conflict exists. Use
  policies for anything a policy can set (length limits, TTLs, dead-lettering).
- **Self-lockout is refused.** The state is rejected if it would delete the user
  the behavior connects as, revoke one of its permissions, take away its
  `administrator` tag, or give it a different password than the one it connects
  with. To rotate that user's password, change it on the broker out of band
  (`rabbitmqctl change_password`), then update the vault value both arguments
  read.
- When a write fails, `apply` stops, records the changes it already made and the
  error, and fails.

## Health checks

`health` calls the broker's `/api/health/checks/*` endpoints:

- `alarms` and `local-alarms` (memory or disk alarms)
- `virtual-hosts` (every vhost running)
- `node-is-quorum-critical`
- `certificate-expiration` (TLS listener certificates expiring within
  `certificateExpiryDays`, default 30; 0 skips it)
- `port-listener` for each port in `ports`

A check that answers with an unexpected status (for example one an older broker
lacks) is recorded as failed with that status. The result is written first; then
the method fails if any check failed, unless `failOnUnhealthy` is false.

## TLS

`url` must be `https://` or `http://`, without a user name or password in it.
Prefer `https`: the API user's password goes with every request, and over `http`
a warning is logged. For `https` the broker's certificate is verified against
the system trust store, or against `caCert` when it is set. `skipTlsVerify`
turns verification off (with a warning); prefer `caCert`. `timeoutSeconds`
bounds each whole request, not just idle time.

## Development

```sh
~/.swamp/deno/deno check extensions/behaviors/rabbitmq.ts
~/.swamp/deno/deno test -A extensions/behaviors/rabbitmq_test.ts
```

The tests run against an in-memory fake broker and make no network calls.

## License

MIT
