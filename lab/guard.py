"""Scope guard: the lab may only ever touch public, non-fork repositories owned by the configured user.

This is the hard boundary that keeps employer-owned (organisation) code, private code and forks
of third-party code out of reach, even if config.toml is edited by mistake.
"""

import re

REPO_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


class ScopeError(Exception):
    """Raised when a repository falls outside the allowed scope. Always fatal."""


def validate_repo_names(owner: str, repos: list[str]) -> None:
    if not repos:
        raise ScopeError("config lists no repositories")
    for name in repos:
        if "/" in name:
            raise ScopeError(f"'{name}': list bare repo names; owner is always '{owner}'")
        if not REPO_NAME_PATTERN.match(name):
            raise ScopeError(f"'{name}': invalid repository name")
    if len(set(repos)) != len(repos):
        raise ScopeError("config lists a repository more than once")


def assert_in_scope(meta: dict, owner: str) -> None:
    """Check live repo metadata from the GitHub API before any data is read from it."""
    full_name = meta.get("full_name", "?")
    repo_owner = meta.get("owner") or {}
    if repo_owner.get("login", "").lower() != owner.lower():
        raise ScopeError(f"{full_name}: owned by '{repo_owner.get('login')}', not '{owner}'")
    if repo_owner.get("type") != "User":
        raise ScopeError(f"{full_name}: owner is an organisation; organisation code is never accessed")
    if meta.get("private") or meta.get("visibility", "public") != "public":
        raise ScopeError(f"{full_name}: not public")
    if meta.get("fork"):
        raise ScopeError(f"{full_name}: is a fork; forks may contain third-party code")
