"""``infra/scripts/descope_lookup.py``: the plan-time Descope lookups behind ``infra/lookups.tf``.

Its parsing decides whether live permissions, roles, tenants and the FGA schema are imported,
created, or left alone, so every response shape it accepts or refuses is pinned here. The script
is driven through ``main()`` with canned responses in place of HTTP: no request leaves the test.
"""

import importlib.util
import io
import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "infra" / "scripts" / "descope_lookup.py"
KEY = "test-management-key"


def _load():
    spec = importlib.util.spec_from_file_location("descope_lookup", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def lookup():
    return _load()


GOOD = {
    "/v1/mgmt/permission/all": {"permissions": [{"id": "P1", "name": "projects.read"}]},
    "/v1/mgmt/role/all": {
        "roles": [
            {"id": "R1", "name": "viewer"},
            {"id": "R2", "name": "owner", "tenantId": None},
            {"id": "RT", "name": "admin", "tenantId": "T9"},
        ]
    },
    "/v1/mgmt/tenant/all": {"tenants": [{"id": "TA", "name": "Acme Corp"}, {"id": "TX", "name": "Other"}]},
    "/v1/mgmt/project/settings": {"rotateJwt": True, "inactivityTime": 30, "inactivityTimeUnit": "minutes"},
    "/v1/mgmt/fga/schema": {"dsl": "model AuthZ 1.0", "schema": {"x": 1}},
}


def run(lookup, monkeypatch, capsys, responses=None, query=None, key=KEY, raw=False):
    """Run main() against canned responses; return its parsed output, or the failure message.

    With raw=True, return main()'s stdout and stderr together, unparsed.
    """
    bodies = {**GOOD, **(responses or {})}

    def fake_get(url, project_id, management_key):
        assert management_key == key
        return bodies[url.split(".com", 1)[1]]

    monkeypatch.setattr(lookup, "get", fake_get)
    if key is None:
        monkeypatch.delenv("DESCOPE_MANAGEMENT_KEY", raising=False)
    else:
        monkeypatch.setenv("DESCOPE_MANAGEMENT_KEY", key)
    monkeypatch.delenv("DESCOPE_BASE_URL", raising=False)
    q = {"project_id": "Pproject", "tenant_names": json.dumps(["Acme Corp"]), **(query or {})}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(q)))
    try:
        lookup.main()
    except SystemExit:
        return capsys.readouterr().err
    captured = capsys.readouterr()
    if raw:
        return captured.out + captured.err
    out = json.loads(captured.out)
    assert all(isinstance(v, str) for v in out.values()), "data.external needs a flat map of strings"
    return {k: json.loads(v) if k != "fga_schema_present" else v for k, v in out.items()}


def test_ids_by_name_with_tenant_scoped_roles_left_out(lookup, monkeypatch, capsys):
    out = run(lookup, monkeypatch, capsys)
    assert out["permissions"] == {"projects.read": "P1"}
    assert out["roles"] == {"viewer": "R1", "owner": "R2"}  # a null tenantId is project-level
    assert out["tenants"] == {"Acme Corp": ["TA"]}  # only the wanted names
    assert out["fga_schema_present"] == "true"


def test_the_key_never_reaches_the_output(lookup, monkeypatch, capsys):
    printed = run(lookup, monkeypatch, capsys, raw=True)
    assert '"permissions"' in printed  # the output really was captured
    assert KEY not in printed


def test_missing_key_fails(lookup, monkeypatch, capsys):
    assert "DESCOPE_MANAGEMENT_KEY is not set" in run(lookup, monkeypatch, capsys, key=None)


def test_duplicate_permission_name_fails(lookup, monkeypatch, capsys):
    dup = {"permissions": [{"id": "P1", "name": "a"}, {"id": "P2", "name": "a"}]}
    assert "two permissions are named 'a'" in run(lookup, monkeypatch, capsys, {"/v1/mgmt/permission/all": dup})


@pytest.mark.parametrize("body", [{}, {"permissions": []}])
def test_empty_permissions_fail_unless_the_project_is_declared_new(lookup, monkeypatch, capsys, body):
    responses = {"/v1/mgmt/permission/all": body}
    assert "descope_new_project = true" in run(lookup, monkeypatch, capsys, responses)
    out = run(lookup, monkeypatch, capsys, responses, query={"new_project": "true"})
    assert out["permissions"] == {}


def test_a_renamed_field_fails_even_for_a_new_project(lookup, monkeypatch, capsys):
    responses = {"/v1/mgmt/role/all": {"items": []}}
    assert "has no 'roles' list" in run(lookup, monkeypatch, capsys, responses, query={"new_project": "true"})


def test_tenants_elsewhere_in_the_project_are_none_of_its_business(lookup, monkeypatch, capsys):
    tenants = {
        "tenants": [
            {"id": "TA", "name": "Acme Corp"},
            {"id": "TB", "name": "Acme Corp"},  # a duplicate of a wanted name is returned, not fatal
            {"id": "T1", "name": "Dup"},
            {"id": "T2", "name": "Dup"},  # a duplicate elsewhere is skipped
            {"id": "T3", "name": ["not", "a", "string"]},  # so is a malformed tenant
        ]
    }
    out = run(lookup, monkeypatch, capsys, {"/v1/mgmt/tenant/all": tenants})
    assert out["tenants"] == {"Acme Corp": ["TA", "TB"]}


def test_an_empty_project_has_no_tenants(lookup, monkeypatch, capsys):
    out = run(lookup, monkeypatch, capsys, {"/v1/mgmt/tenant/all": {}})
    assert out["tenants"] == {"Acme Corp": []}


def test_session_settings_are_allowlisted_and_read_like_the_provider(lookup, monkeypatch, capsys):
    settings = {
        "rotateJwt": True,
        "refreshTokenCookieDomain": None,  # a null is absent
        "sessionTokenExpiration": 10,  # a duration without its unit is absent: the provider uses its default
        "inactivityTime": 30,
        "inactivityTimeUnit": "minutes",
        "trustedProxySecret": "must-not-reach-state",
    }
    out = run(lookup, monkeypatch, capsys, {"/v1/mgmt/project/settings": settings})
    assert out["session_settings"] == {"rotateJwt": True, "inactivityTime": 30, "inactivityTimeUnit": "minutes"}


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ({}, "false"),
        ({"version": "v"}, "false"),
        ({"dsl": ""}, "false"),
        ({"dsl": "model AuthZ 1.0"}, "true"),
        ({"schema": {"x": 1}}, "fail"),
        ({"dsl": "  ", "schema": {"x": 1}}, "fail"),
        ({"dsl": 5}, "fail"),
    ],
)
def test_fga_schema_is_absent_only_when_the_api_says_it_is_empty(lookup, monkeypatch, capsys, body, expected):
    out = run(lookup, monkeypatch, capsys, {"/v1/mgmt/fga/schema": body})
    if expected == "fail":
        assert isinstance(out, str) and "fga/schema" in out
    else:
        assert out["fga_schema_present"] == expected


@pytest.mark.parametrize(
    ("project_id", "override", "expected"),
    [
        ("P2abc", "", "https://api.descope.com"),
        ("P" + "use1" + "x" * 27, "", "https://api.use1.descope.com"),
        ("P2abc", "https://api.example.test/", "https://api.example.test"),
    ],
)
def test_base_url(lookup, monkeypatch, project_id, override, expected):
    monkeypatch.setenv("DESCOPE_BASE_URL", override)
    assert lookup.base_url(project_id) == expected


@pytest.mark.parametrize("override", ["http://api.descope.com", "file:///etc/passwd"])
def test_base_url_refuses_anything_but_https(lookup, monkeypatch, override):
    monkeypatch.setenv("DESCOPE_BASE_URL", override)
    with pytest.raises(SystemExit):
        lookup.base_url("P2abc")


def test_redirects_are_refused_so_the_key_cannot_follow_them(lookup):
    request = urllib.request.Request("https://api.descope.com/x", headers={"Authorization": "Bearer p:k"})
    with pytest.raises(urllib.error.HTTPError, match="refusing redirect"):
        lookup._NoRedirect().redirect_request(request, None, 302, "Found", {}, "http://elsewhere.test/x")


def test_roles_that_are_all_tenant_scoped_count_as_none(lookup, monkeypatch, capsys):
    roles = {"roles": [{"id": "RT", "name": "admin", "tenantId": "T9"}]}
    assert "descope_new_project = true" in run(lookup, monkeypatch, capsys, {"/v1/mgmt/role/all": roles})


@pytest.mark.parametrize("project_id", ["", "Px/#a" + "b" * 28, "P2ab.evil", "notP"])
def test_project_id_must_look_like_one(lookup, monkeypatch, capsys, project_id):
    assert "Descope project ID" in run(lookup, monkeypatch, capsys, query={"project_id": project_id})
