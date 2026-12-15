# readiness

A deployment readiness gate. Config and a signed policy go in, a verdict comes out:

| verdict | exit | meaning |
| --- | --- | --- |
| PASS | 0 | a person with authority signed these obligations, the deployment is the revision under test, and the application's own obligations passed against it |
| FAIL | 1 | the obligations ran and one of them is violated |
| BLOCKED | 2 | it could not be verified: the deployment is not the revision under test, the obligation command could not reach it, or the policy does not bind the files present |
| UNAUTHORISED | 3 | there is no valid signature, the approver or their authority is missing, the policy is a draft, the policy is scoped to another application, or a bound artifact no longer matches its digest |

`BLOCKED` and `UNAUTHORISED` never exit 0. A gate that cannot tell is not a gate that says yes.

## Usage

```
readiness gate --config <path-or-url> --policy <path-or-url> --revision <sha> [--json] [--out report.json]
```

`--config` and `--policy` accept http(s) URLs, so the gate runs from outside the application's tree.

The application supplies, in its config:

- `deployment.base_url` and `deployment.identity` (a path and a JSON field that reports the deployed revision)
- `obligations.command`, the application's own check, with `{base}` substituted, and `cwd`

The policy supplies the approval, the digests of the artifacts that hold the obligations, and the required check name.

## Design constraints, and why

1. **The verifier and the required workflow must live outside the candidate's control.** Today the
   assertions, the workflow that runs them and the signed policy can all live in the same repository
   the candidate can edit. Binding their digests into the policy raises the cost of tampering, but a
   candidate that edits all three together can still produce a green result. That is acceptable for a
   demonstration and is not acceptable as a general control. The shape that fixes it: the workflow and
   this verifier live in this repository, pinned by digest, and only the signed policy lives in the
   application. Written down here so it is not rediscovered later.

2. **The signature records authority to require the check, not a review of each obligation.** The
   approver authorises the gate and the artifact that holds the obligations; the bundle says so
   explicitly in `approval_scope` and `approval_note`. A verdict must never be read as "the approver
   read every rule".

3. **The gate judges a deployment, not a repository.** A green run against a deployment that is not
   the revision under test is a green run for something else, so that case is BLOCKED, not PASS.

4. **No application knowledge in the core.** Nothing in this package knows a route, a service, a
   product or a smoke assertion. The obligations arrive as a command, and the artifacts that hold
   them arrive as digests.

## Status

The core works and has produced all four verdicts against a real deployment (a Next.js shop on a
free host, checked from outside its repository). Two things are not built yet: the workflow here that
invokes the pinned verifier, and any notion of a second application on a different framework.
