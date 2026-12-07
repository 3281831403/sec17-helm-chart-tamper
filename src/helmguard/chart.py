"""Helm chart release guard: chart metadata, dependencies, values and workloads."""

from __future__ import annotations

import hashlib
import re

ERROR = "chart rejected"
STAGES = ("unpack", "metadata", "dependencies", "values", "admit")
MAX_DEPENDENCIES = 6
MAX_VALUES = 8
MAX_VALUE_DEPTH = 3

SEMVER = re.compile(r"^(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
PATH = re.compile(r"^[a-z0-9][a-z0-9._-]{0,120}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
VALUE_KEY = re.compile(r"^[a-zA-Z][a-zA-Z0-9]{0,30}$")
IMAGE = re.compile(r"^([a-z0-9.-]+)/([a-z0-9._/-]+)(?::([A-Za-z0-9._-]+))?@sha256:([0-9a-f]{64})$")

CHART_KEYS = ("name", "version", "apiVersion")
DEPENDENCY_KEYS = ("name", "version", "repository", "digest")
WORKLOAD_KEYS = ("kind", "name", "namespace", "image", "securityContext")
SECURITY_KEYS = ("runAsNonRoot", "privileged")
BUNDLE_KEYS = ("chart", "dependencies", "values", "workload", "policy")
POLICY_KEYS = (
    "minVersion",
    "repositories",
    "dependencies",
    "valuesAllow",
    "registries",
    "namespaces",
)


def _fail():
    raise ValueError(ERROR)


def _semver(text):
    match = SEMVER.match(text)
    if match is None:
        _fail()
    return tuple(int(part) for part in match.groups())


def profile():
    """Report the release vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "apiVersion": "v2",
        "dependencies": MAX_DEPENDENCIES,
        "values": MAX_VALUES,
        "digest": "sha256",
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "workloads": [],
        "audit": [],
    }


def unpack(chart):
    """Validate the chart header."""
    if not isinstance(chart, dict) or set(chart) != set(CHART_KEYS):
        _fail()
    name = chart["name"]
    version = chart["version"]
    api = chart["apiVersion"]
    if not isinstance(name, str) or NAME.match(name) is None:
        _fail()
    if not isinstance(version, str):
        _fail()
    _semver(version)
    if api != "v2":
        _fail()
    return {
        "state": "unpacked",
        "stage": "unpack",
        "stages": [STAGES[0]],
        "chart": {"name": name, "version": version, "apiVersion": api},
        "workloads": [],
        "audit": [],
    }


def metadata(state, policy):
    """Check that the chart version is not below the release floor."""
    if state.get("stage") != "unpack":
        return state
    floor = policy["minVersion"]
    if not isinstance(floor, str):
        _fail()
    if _semver(state["chart"]["version"]) < _semver(floor):
        return dict(state, stage="metadata", stages=list(STAGES[:2]), decision="rejected",
                    reason="chart_too_old")
    return dict(state, stage="metadata", stages=list(STAGES[:2]), decision="accepted")


def dependencies(state, policy):
    """Pin every chart dependency to an allowed repository, version and digest."""
    if state.get("stage") != "metadata":
        return state
    entries = state["dependencies"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_DEPENDENCIES:
        _fail()
    repositories = policy["repositories"]
    pinned = policy["dependencies"]
    if not isinstance(repositories, list) or not isinstance(pinned, dict):
        _fail()
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != set(DEPENDENCY_KEYS):
            _fail()
        name = entry["name"]
        repository = entry["repository"]
        digest = entry["digest"]
        if not isinstance(name, str) or NAME.match(name) is None:
            _fail()
        if name in seen:
            return dict(state, stage="dependencies", stages=list(STAGES[:3]), decision="rejected",
                        reason="duplicate_dependency")
        seen.add(name)
        if not isinstance(repository, str) or repository not in repositories:
            return dict(state, stage="dependencies", stages=list(STAGES[:3]), decision="rejected",
                        reason="untrusted_repository")
        expected = pinned.get(name)
        if expected is None:
            return dict(state, stage="dependencies", stages=list(STAGES[:3]), decision="rejected",
                        reason="undeclared_dependency")
        if not isinstance(expected, dict):
            _fail()
        if not isinstance(digest, str) or DIGEST.match(digest) is None:
            _fail()
        if digest != expected["digest"]:
            return dict(state, stage="dependencies", stages=list(STAGES[:3]), decision="rejected",
                        reason="digest_mismatch")
        if entry["version"] != expected["version"]:
            return dict(state, stage="dependencies", stages=list(STAGES[:3]), decision="rejected",
                        reason="version_mismatch")
    return dict(state, stage="dependencies", stages=list(STAGES[:3]), decision="accepted")


def _flatten(prefix, value, out):
    if isinstance(value, dict):
        if not value:
            out.append(prefix.rstrip("."))
        for key, item in value.items():
            if not isinstance(key, str) or VALUE_KEY.match(key) is None:
                _fail()
            _flatten(prefix + key + ".", item, out)
    else:
        out.append(prefix.rstrip("."))


def values(state, policy):
    """Check that every overridden value path is allowed."""
    if state.get("stage") != "dependencies":
        return state
    overrides = state["values"]
    allowed = policy["valuesAllow"]
    if not isinstance(overrides, dict) or not isinstance(allowed, list):
        _fail()
    paths = []
    for key, item in overrides.items():
        if not isinstance(key, str) or VALUE_KEY.match(key) is None:
            _fail()
        _flatten(key + ".", item, paths)
    if len(paths) > MAX_VALUES:
        return dict(state, stage="values", stages=list(STAGES[:4]), decision="rejected",
                    reason="values_too_wide")
    for path in paths:
        if path.count(".") + 1 > MAX_VALUE_DEPTH:
            return dict(state, stage="values", stages=list(STAGES[:4]), decision="rejected",
                        reason="values_too_deep")
        if path not in allowed:
            return dict(state, stage="values", stages=list(STAGES[:4]), decision="rejected",
                        reason="value_not_allowed")
    return dict(state, stage="values", stages=list(STAGES[:4]), decision="accepted")


def admit(state, policy):
    """Admit the workload only when image, namespace and security context are safe."""
    if state.get("stage") != "values":
        return state
    workload = state["workload"]
    if not isinstance(workload, dict) or set(workload) != set(WORKLOAD_KEYS):
        _fail()
    images = policy["registries"]
    namespaces = policy["namespaces"]
    if not isinstance(images, list) or not isinstance(namespaces, list):
        _fail()
    image = workload["image"]
    match = IMAGE.match(image) if isinstance(image, str) else None
    if match is None:
        return dict(state, stage="admit", stages=list(STAGES), decision="rejected",
                    reason="unpinned_image", workloads=[])
    registry, path, tag, digest = match.groups()
    if tag == "latest":
        return dict(state, stage="admit", stages=list(STAGES), decision="rejected",
                    reason="unpinned_tag", workloads=[])
    if registry not in images:
        return dict(state, stage="admit", stages=list(STAGES), decision="rejected",
                    reason="untrusted_registry", workloads=[])
    namespace = workload["namespace"]
    if not isinstance(namespace, str) or namespace not in namespaces:
        return dict(state, stage="admit", stages=list(STAGES), decision="rejected",
                    reason="untrusted_namespace", workloads=[])
    security = workload["securityContext"]
    if (
        not isinstance(security, dict)
        or set(security) != set(SECURITY_KEYS)
        or security["runAsNonRoot"] is not True
        or security["privileged"] is not False
    ):
        return dict(state, stage="admit", stages=list(STAGES), decision="rejected",
                    reason="unsafe_context", workloads=[])
    return dict(
        state,
        stage="admit",
        stages=list(STAGES),
        decision="accepted",
        workloads=[dict(workload)],
        reason="workload_admitted",
    )


def emit(admitted):
    """Emit the release record."""
    if admitted.get("stage") != "admit":
        return admitted
    if admitted["decision"] != "accepted":
        return _rejected("admit", admitted["reason"])
    workloads = [dict(item) for item in admitted["workloads"]]
    record = {
        "chart": admitted["chart"]["name"],
        "version": admitted["chart"]["version"],
        "namespace": workloads[0]["namespace"],
        "image": workloads[0]["image"],
    }
    return {
        "state": "accepted",
        "stage": "emit",
        "stages": list(STAGES),
        "reason": "workload_admitted",
        "workloads": workloads,
        "audit": [
            {
                "chart": record["chart"],
                "version": record["version"],
                "digest": hashlib.sha256(
                    ("%s@%s" % (record["chart"], record["image"])).encode("utf-8")
                ).hexdigest()[:16],
            }
        ],
    }


def run_release(bundle):
    """Drive unpack, metadata, dependencies, values and admit with rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("unpack", "malformed_bundle")
    policy = bundle["policy"]
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected("unpack", "malformed_policy")
    try:
        state = unpack(bundle["chart"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("unpack", "malformed_chart")
    state = dict(state, dependencies=bundle["dependencies"], values=bundle["values"],
                 workload=bundle["workload"])
    try:
        state = metadata(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("metadata", "malformed_metadata")
    if state["decision"] != "accepted":
        return _rejected("metadata", state["reason"])
    try:
        state = dependencies(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("dependencies", "malformed_dependency")
    if state["decision"] != "accepted":
        return _rejected("dependencies", state["reason"])
    try:
        state = values(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("values", "malformed_values")
    if state["decision"] != "accepted":
        return _rejected("values", state["reason"])
    try:
        state = admit(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("admit", "malformed_workload")
    if state["decision"] != "accepted":
        return _rejected("admit", state["reason"])
    return emit(state)
