# Kubernetes Runtime Detection Lab

A local, dependency-free detector for suspicious Kubernetes API activity in
Kubernetes audit-event JSON Lines (JSONL). It reads recorded events and writes
one JSON alert per match. It does not connect to a cluster, run commands in
containers, or perform response actions.

## Requirements and quick start

- Node.js 20 or later
- No npm dependencies

```sh
npm test
npm run demo
node src/cli.js fixtures/baseline.jsonl
```

The benign baseline exits successfully without output. The synthetic suspicious
fixture emits four alerts. Analyze a local audit log or pipe records to stdin:

```sh
node src/cli.js path/to/audit.jsonl
cat path/to/audit.jsonl | node src/cli.js
```

Input must be one Kubernetes audit event JSON object per line. Blank lines are
ignored. Malformed JSON or non-object records are reported to stderr with the
line number; processing continues, and the command exits with status 2. Alerts
are JSONL on stdout, suitable for a local downstream parser.

## Detections

| Rule | Signal | Severity | ATT&CK mapping |
| --- | --- | --- | --- |
| KRD001 | `create` on `pods/exec` | High | [T1609: Container Administration Command](https://attack.mitre.org/techniques/T1609/) |
| KRD002 | `get`, `list`, or `watch` on `secrets` | Medium (`get`), high (`list`/`watch`) | [T1552.007: Container API](https://attack.mitre.org/techniques/T1552/007/) |
| KRD003 | Create, update, or patch a role binding | High | [T1098: Account Manipulation](https://attack.mitre.org/techniques/T1098/) |
| KRD004 | Workload requests privileged mode, host PID/network/IPC, or a hostPath mount | High | [T1610: Deploy Container](https://attack.mitre.org/techniques/T1610/) |

Alerts include the rule and rationale, severity, ATT&CK technique and URL, plus
available audit ID, timestamp, stage, verb, user and groups, source IPs, user
agent, response code, namespace, resource, subresource, object name, and request
URI. Missing source fields are represented as `null` or empty arrays rather
than inferred. ATT&CK mappings provide investigation context, not proof of
malicious intent.

## Safe scenarios and limitations

`fixtures/baseline.jsonl` and `fixtures/suspicious.jsonl` contain fabricated
identities, reserved documentation IP ranges, and non-routable example image
names. They are data samples only. No cluster, credentials, container runtime,
or offensive command is needed. The rules identify audit-event patterns, not
confirmed compromise; tune them to the cluster’s workload and access patterns.
This lab does not correlate events, validate audit-policy completeness, or
inspect runtime process telemetry.

## Development

Run `npm test` for deterministic local tests of baseline silence, all four
synthetic detections and alert evidence, a benign workload, and malformed input.
GitHub Actions runs the same tests and demo on pushes and pull requests.
