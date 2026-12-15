"""The gate itself: config in, verdict out. No knowledge of any application's routes or services."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

PASS, FAIL, BLOCKED, UNAUTHORISED = "PASS", "FAIL", "BLOCKED", "UNAUTHORISED"
EXIT = {PASS: 0, FAIL: 1, BLOCKED: 2, UNAUTHORISED: 3}


def load_json(source):
    """A config or policy can be a path or an http(s) URL, so a gate can run outside the app's tree."""
    if source.startswith(("http://", "https://")):
        with urllib.request.urlopen(source, timeout=20) as response:
            return json.loads(response.read().decode())
    with open(source, encoding="utf-8") as handle:
        return json.load(handle)


def canonical(bundle):
    return json.dumps({k: v for k, v in bundle.items() if k != "signature"}, sort_keys=True).encode()


def digest_of(bundle):
    return hashlib.sha256(canonical(bundle)).hexdigest()


def sha256_file(path):
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def check_policy(policy, config, reasons):
    """A verdict is only meaningful if a person with authority said these obligations bind."""
    if policy.get("draft"):
        reasons.append({"code": "POLICY_DRAFT", "detail": "the policy is a draft and is not authorised"})
        return False
    if policy.get("signature") != digest_of(policy):
        reasons.append({"code": "POLICY_TAMPERED",
                        "detail": "the signature does not match the policy contents"})
        return False
    approver = policy.get("approver") or {}
    authority = approver.get("authority") or {}
    if not approver.get("name") or not approver.get("role"):
        reasons.append({"code": "APPROVER_MISSING", "detail": "no approver and role named"})
        return False
    if not authority.get("message_id") or not authority.get("granted_at"):
        reasons.append({"code": "AUTHORITY_MISSING",
                        "detail": "the approver's authority is not recorded as a message and a time"})
        return False
    applies = (policy.get("applies_to") or {}).get("application")
    if applies != config.get("app"):
        reasons.append({"code": "POLICY_SCOPE_MISMATCH",
                        "detail": "policy applies to %r, config is for %r" % (applies, config.get("app"))})
        return False
    return True


def check_obligations_binding(policy, config, reasons):
    """The policy must describe the artifacts that will actually run. Edit any of them and the approval
    lapses, because the thing that was approved is no longer the thing being enforced."""
    artifacts = policy.get("artifacts") or []
    if not artifacts:
        reasons.append({"code": "OBLIGATIONS_UNBOUND",
                        "detail": "policy binds no artifacts, so nothing it says can be checked"})
        return False
    for artifact in artifacts:
        path = artifact.get("path")
        recorded = artifact.get("digest")
        if not path or not recorded:
            reasons.append({"code": "OBLIGATIONS_UNBOUND", "detail": "an artifact entry has no path or digest"})
            return False
        if not os.path.exists(path):
            reasons.append({"code": "ARTIFACT_MISSING", "detail": "%s does not exist" % path})
            return False
        actual = sha256_file(path)
        if actual != recorded:
            reasons.append({"code": "ARTIFACT_CHANGED",
                            "detail": "%s changed since it was approved (%s != %s)"
                                      % (path, actual[:12], recorded[:12])})
            return False
    declared = (policy.get("required_check") or {}).get("name")
    configured = config.get("required_check")
    if declared and configured and declared != configured:
        reasons.append({"code": "CHECK_NAME_MISMATCH",
                        "detail": "policy binds %r, config declares %r" % (declared, configured)})
        return False
    return True


def check_identity(config, revision, reasons):
    """A deployment that will not say which revision it is cannot be verified, only believed."""
    deployment = config.get("deployment") or {}
    base = deployment.get("base_url")
    identity = deployment.get("identity") or {}
    url = base.rstrip("/") + identity.get("path", "/version")
    try:
        with urllib.request.urlopen(url, timeout=20) as response:
            payload = json.loads(response.read().decode())
    except (urllib.error.URLError, OSError, ValueError) as error:
        reasons.append({"code": "DEPLOYMENT_UNREACHABLE", "detail": "%s: %s" % (url, error)})
        return False
    observed = payload.get(identity.get("field", "build"))
    if observed is None:
        reasons.append({"code": "DEPLOYMENT_IDENTITY_MISSING",
                        "detail": "%s returned no %r" % (url, identity.get("field", "build"))})
        return False
    if revision and observed != revision:
        reasons.append({"code": "DEPLOYMENT_IDENTITY_MISMATCH",
                        "detail": "deployment reports %s, the revision under test is %s"
                                  % (observed, revision)})
        return False
    return True


def run_obligations(config, reasons):
    """The application's own assertions, run against the deployment. The framework never looks inside."""
    obligations = config.get("obligations") or {}
    command = obligations.get("command")
    if not command:
        reasons.append({"code": "OBLIGATIONS_MISSING", "detail": "config names no obligation command"})
        return False
    base = (config.get("deployment") or {}).get("base_url", "")
    argv = [part.replace("{base}", base) for part in command]
    cwd = obligations.get("cwd") or None
    completed = subprocess.run(argv, capture_output=True, text=True, cwd=cwd)
    tail = (completed.stdout or "").strip().splitlines()[-12:]
    reasons.append({"code": "OBLIGATIONS_RUN", "detail": " ".join(argv), "output": tail,
                    "exit": completed.returncode})
    if completed.returncode == 2:
        reasons.append({"code": "OBLIGATIONS_UNVERIFIABLE",
                        "detail": "the obligation command could not reach the deployment"})
        return None
    if completed.returncode != 0:
        reasons.append({"code": "OBLIGATION_VIOLATED",
                        "detail": "the obligation command exited %d" % completed.returncode})
        return False
    return True


def gate(config_source, policy_source, revision):
    reasons = []
    config = load_json(config_source)
    policy = load_json(policy_source)

    authorised = check_policy(policy, config, reasons) and check_obligations_binding(policy, config, reasons)
    if not authorised:
        return UNAUTHORISED, reasons

    if not check_identity(config, revision, reasons):
        return BLOCKED, reasons

    outcome = run_obligations(config, reasons)
    if outcome is None:
        return BLOCKED, reasons
    return (PASS if outcome else FAIL), reasons


def main(argv=None):
    parser = argparse.ArgumentParser(prog="readiness", description="Verify a deployment against a signed policy.")
    sub = parser.add_subparsers(dest="command", required=True)

    gate_parser = sub.add_parser("gate", help="verify a deployment and return a verdict")
    gate_parser.add_argument("--config", required=True, help="the application's config, path or URL")
    gate_parser.add_argument("--policy", required=True, help="the signed policy, path or URL")
    gate_parser.add_argument("--revision", default="", help="the revision under test")
    gate_parser.add_argument("--json", action="store_true")
    gate_parser.add_argument("--out", default="", help="write the full report here")

    args = parser.parse_args(argv)
    verdict, reasons = gate(args.config, args.policy, args.revision)

    report = {"verdict": verdict, "revision": args.revision, "reasons": reasons}
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("verdict: %s" % verdict)
        for reason in reasons:
            print("  %-28s %s" % (reason.get("code"), reason.get("detail")))
            for line in reason.get("output") or []:
                print("      %s" % line)
    return EXIT[verdict]


if __name__ == "__main__":
    sys.exit(main())
