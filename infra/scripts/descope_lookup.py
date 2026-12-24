#!/usr/bin/env python3
"""Plan-time lookups against the Descope management API, for data.external in lookups.tf.

The official descope/descope provider has no data sources. This program reads
what the root needs from the live project and prints it as the flat JSON object
of strings the external data source requires:

    permissions       JSON object, permission name -> server-assigned ID
    roles             JSON object, project-level role name -> ID
    tenants           JSON object, wanted tenant name -> list of IDs
    session_settings  JSON object of the session settings lookups.tf compares
    fga_schema_present  "true" when the project has a non-empty FGA schema

Authentication comes from the environment, never from Terraform: the
management key is DESCOPE_MANAGEMENT_KEY, the variable the descope provider
already reads in the workspace. Terraform stores a data source's query and
result in state, so neither carries the key. DESCOPE_BASE_URL, when set,
overrides the API host, as it does for the provider.

Any HTTP error, unexpected response body, or duplicate permission or role name
exits non-zero and fails the plan. An empty result is never returned in place
of an error, because an empty permission or role map would plan every live
object as a create.

Standard library only: it runs on the HCP Terraform runner.
"""

import http.client
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import NoReturn

# The session settings lookups.tf compares, and nothing else: the project
# settings response also carries values that must not reach state.
SESSION_KEYS = (
    "rotateJwt",
    "enableInactivity",
    "trustedDeviceExtendOnTrustedLogin",
    "refreshTokenResponseMethod",
    "sessionTokenResponseMethod",
    "refreshTokenCookiePolicy",
    "sessionTokenCookiePolicy",
    "refreshTokenCookieDomain",
    "sessionTokenCookieDomain",
    "userTemplateId",
    "keyTemplateId",
)
NEW_PROJECT_HINT = "If this project really has none yet, plan with descope_new_project = true."
SESSION_DURATION_KEYS = (
    "refreshTokenExpiration",
    "sessionTokenExpiration",
    "stepupTokenExpiration",
    "trustedDeviceTokenExpiration",
    "keySessionTokenExpiration",
    "inactivityTime",
)


def fail(message: str) -> NoReturn:
    sys.stderr.write(f"descope_lookup: {message}\n")
    sys.exit(1)


def base_url(project_id: str) -> str:
    """The API host, derived from the project ID the way the Descope SDKs do."""
    override = os.environ.get("DESCOPE_BASE_URL", "").strip()  # noqa: TID251 - operator script, outside the app
    if override:
        if not override.startswith("https://"):
            fail("DESCOPE_BASE_URL must be an https:// URL")
        return override.rstrip("/")
    if len(project_id) >= 32:
        return f"https://api.{project_id[1:5]}.descope.com"
    return "https://api.descope.com"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects: urllib would copy the Authorization header to the new host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"refusing redirect to {newurl}", headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


def get(url: str, project_id: str, key: str) -> dict:
    # base_url() only ever yields an https:// URL, so S310's file:/custom-scheme risk does not apply.
    request = urllib.request.Request(  # noqa: S310
        url,
        headers={
            "Accept": "application/json",
            "Authorization": f"Bearer {project_id}:{key}",
            # Descope's edge refuses urllib's default User-Agent with a 403.
            "User-Agent": "identity-stack-infra-lookup/1",
        },
    )
    path = url.split(".com", 1)[-1]
    try:
        with _OPENER.open(request, timeout=30) as response:
            body = response.read()
    except urllib.error.HTTPError as err:
        fail(f"GET {path} returned HTTP {err.code}; check the project ID and DESCOPE_MANAGEMENT_KEY")
    except urllib.error.URLError as err:
        fail(f"GET {path} failed: {err.reason}")
    except (OSError, http.client.HTTPException) as err:
        fail(f"GET {path} failed: {err}")
    try:
        data = json.loads(body)
    except ValueError:
        fail(f"GET {path} returned a body that is not JSON")
    if not isinstance(data, dict):
        fail(f"GET {path} returned {type(data).__name__}, not a JSON object")
    return data


def listed(data: dict, field: str, path: str, empty_ok: bool) -> list:
    """The response's list.

    The JSON gateway leaves an empty list out, so an empty project can answer
    {}. Whether that reads as an empty list is the caller's decision
    (empty_ok): for permissions and roles it would plan every live object as a
    create if the response were wrong, so it is allowed only when the operator
    says the project is new. A body with other fields but not this one, or this
    one not a list, looks like a renamed field and always fails.
    """
    if not data:
        if empty_ok:
            return []
        fail(f"GET {path} returned no '{field}'. {NEW_PROJECT_HINT}")
    items = data.get(field)
    if not isinstance(items, list):
        fail(f"GET {path} has no '{field}' list; the API response changed")
    return items


def by_name(data: dict, field: str, path: str, empty_ok: bool, keep=lambda item: True) -> dict:
    # The empty-list guard runs on what is kept, so a list whose every entry
    # the filter drops (all roles tenant-scoped) is refused like an empty one.
    items = [item for item in listed(data, field, path, empty_ok) if isinstance(item, dict) and keep(item)]
    if not items and not empty_ok:
        fail(f"GET {path} returned no usable {field}. {NEW_PROJECT_HINT}")
    ids: dict = {}
    for item in items:
        name, ident = item.get("name"), item.get("id")
        if not isinstance(name, str):
            fail(f"GET {path} returned a {field[:-1]} without a name")
        if not isinstance(ident, str) or not ident:
            fail(f"GET {path} returned {field[:-1]} {name!r} without an ID")
        if name in ids:
            fail(f"two {field} are named {name!r}; looking one up by name would be a guess")
        ids[name] = ident
    return ids


def tenant_ids(data: dict, path: str, wanted: set) -> dict:
    """Name -> list of IDs, for the wanted names only.

    Tenants are created outside Terraform, so the rest of the list is none of
    this root's business: a malformed or duplicate tenant elsewhere is skipped.
    A duplicate among the wanted names is returned as two IDs, not a failure;
    lookups.tf treats it as ambiguous, which only matters before the access key
    is first bound.
    """
    items = listed(data, "tenants", path, empty_ok=True)
    ids: dict = {name: [] for name in sorted(wanted)}
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or item["name"] not in wanted:
            continue
        ident = item.get("id")
        if not isinstance(ident, str) or not ident:
            fail(f"GET {path} returned tenant {item['name']!r} without an ID")
        ids[item["name"]].append(ident)
    return ids


def main() -> None:
    query = json.load(sys.stdin)
    project_id = str(query.get("project_id", "")).strip()
    # The ID becomes part of the API host name, so only the characters Descope
    # project IDs use are accepted.
    if not re.fullmatch(r"P[A-Za-z0-9]+", project_id):
        fail("query.project_id must be a Descope project ID: 'P' followed by letters and digits")
    key = os.environ.get("DESCOPE_MANAGEMENT_KEY", "").strip()  # noqa: TID251 - operator script, outside the app
    if not key:
        fail("DESCOPE_MANAGEMENT_KEY is not set in the environment")

    api = base_url(project_id)

    def read(path: str) -> dict:
        return get(f"{api}{path}", project_id, key)

    # Empty permissions or roles are accepted only for a project the operator
    # declares new (descope_new_project): otherwise an empty answer fails
    # rather than planning creates over live objects.
    new_project = query.get("new_project") == "true"
    permissions = by_name(
        read("/v1/mgmt/permission/all"), "permissions", "/v1/mgmt/permission/all", empty_ok=new_project
    )
    # Project-level roles only: a tenant-scoped role can share a name with one.
    roles = by_name(
        read("/v1/mgmt/role/all"),
        "roles",
        "/v1/mgmt/role/all",
        empty_ok=new_project,
        keep=lambda r: not r.get("tenantId"),
    )
    try:
        names = json.loads(query.get("tenant_names", "[]"))
    except ValueError:
        names = None
    if not isinstance(names, list) or not all(isinstance(n, str) for n in names):
        fail("query.tenant_names must be a JSON list of strings")
    wanted = set(names)
    tenants = tenant_ids(read("/v1/mgmt/tenant/all"), "/v1/mgmt/tenant/all", wanted)

    settings = read("/v1/mgmt/project/settings")
    # A JSON null counts as absent, as the provider treats it.
    session = {k: settings[k] for k in SESSION_KEYS if settings.get(k) is not None}
    # A duration counts only with both its value and its unit: the provider's
    # own reader treats a missing or empty unit as "never set" and uses its
    # default, so lookups.tf does the same rather than reporting drift the
    # provider would not see.
    for k in SESSION_DURATION_KEYS:
        if settings.get(k) is not None and settings.get(f"{k}Unit"):
            session[k] = settings[k]
            session[f"{k}Unit"] = settings[f"{k}Unit"]

    # Whether the project already has an FGA schema to adopt. The API's JSON
    # gateway leaves empty fields out, so a project without a schema may answer
    # {} or {"version": ...}: an empty 'dsl' (or none) with no 'schema' counts
    # as absent. A 'schema' without a non-empty 'dsl', or a 'dsl' that is not a
    # string, fails the plan, because creating the resource over a live schema
    # would overwrite it.
    fga = read("/v1/mgmt/fga/schema")
    dsl = fga.get("dsl")
    if dsl is not None and not isinstance(dsl, str):
        fail("GET /v1/mgmt/fga/schema has a non-string 'dsl'; the API response changed")
    has_dsl = bool(dsl and dsl.strip())
    if fga.get("schema") and not has_dsl:
        fail("GET /v1/mgmt/fga/schema has a schema but no 'dsl'; the API response changed")
    fga_present = has_dsl

    json.dump(
        {
            "fga_schema_present": "true" if fga_present else "false",
            "permissions": json.dumps(permissions, sort_keys=True),
            "roles": json.dumps(roles, sort_keys=True),
            "tenants": json.dumps(tenants, sort_keys=True),
            "session_settings": json.dumps(session, sort_keys=True),
        },
        sys.stdout,
    )


if __name__ == "__main__":
    main()
