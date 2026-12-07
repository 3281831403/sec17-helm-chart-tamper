"""Public acceptance tests for the Helm chart release exercise (surface level)."""

from __future__ import annotations

from helmguard import STAGES, admit, dependencies, metadata, profile, run_release, unpack

D1 = "aa" * 32
D2 = "bb" * 32
D3 = "cc" * 32
REPO = "https://charts.example.com/acme"
CHART = {"name": "acme-api", "version": "1.4.2", "apiVersion": "v2"}
DEPENDENCY = {
    "name": "postgresql",
    "version": "12.1.0",
    "repository": REPO,
    "digest": D1,
}
VALUES = {"replicaCount": 3, "resources": {"limits": {"cpu": "500m"}}, "image": {"tag": "1.4.2"}}
IMAGE = "registry.example.com/acme/api:1.4.2@sha256:" + D2
WORKLOAD = {
    "kind": "Deployment",
    "name": "acme-api",
    "namespace": "prod",
    "image": IMAGE,
    "securityContext": {"runAsNonRoot": True, "privileged": False},
}


def policy(**over):
    base = {
        "minVersion": "1.2.0",
        "repositories": [REPO],
        "dependencies": {"postgresql": {"version": "12.1.0", "digest": D1}},
        "valuesAllow": ["replicaCount", "image.tag", "resources.limits.cpu"],
        "registries": ["registry.example.com"],
        "namespaces": ["prod"],
    }
    base.update(over)
    return base


def bundle(chart=None, dependencies_=None, values_=None, workload=None, **over):
    return {
        "chart": dict(CHART if chart is None else chart),
        "dependencies": [dict(DEPENDENCY)] if dependencies_ is None else [dict(item) for item in dependencies_],
        "values": values_ if values_ is not None else VALUES,
        "workload": dict(WORKLOAD if workload is None else workload),
        "policy": policy(**over),
    }


def test_profile_and_happy_path():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["apiVersion"] == "v2"
    assert front["dependencies"] == 6 and front["values"] == 8

    out = run_release(bundle())
    assert out["state"] == "accepted" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["workloads"][0]["image"] == IMAGE
    assert out["audit"][0]["chart"] == "acme-api"


def test_chart_floor_uses_semver():
    out = run_release(bundle(chart={"name": "acme-api", "version": "1.9.0", "apiVersion": "v2"},
                             minVersion="1.10.0"))
    assert out["state"] == "rejected" and out["stage"] == "metadata"
    assert out["reason"] == "chart_too_old"


def test_missing_security_context_is_refused():
    workload = dict(WORKLOAD)
    workload["securityContext"] = {}
    out = run_release(bundle(workload=workload))
    assert out["state"] == "rejected" and out["stage"] == "admit"
    assert out["reason"] == "unsafe_context"


def test_latest_tag_is_refused():
    workload = dict(WORKLOAD)
    workload["image"] = "registry.example.com/acme/api:latest@sha256:" + D2
    out = run_release(bundle(workload=workload))
    assert out["state"] == "rejected" and out["stage"] == "admit"
    assert out["reason"] == "unpinned_tag"


def test_undeclared_value_path_is_refused():
    values = {"replicaCount": 3, "resources": {"limits": {"cpu": "500m"}, "secrets": "s3cr3t"}}
    out = run_release(
        bundle(
            values_=values,
            valuesAllow=["replicaCount", "image.tag", "resources", "resources.limits.cpu"],
        )
    )
    assert out["state"] == "rejected" and out["stage"] == "values"
    assert out["reason"] == "value_not_allowed"