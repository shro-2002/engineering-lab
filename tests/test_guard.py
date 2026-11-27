import pytest

from lab.guard import ScopeError, assert_in_scope, validate_repo_names

OWNER = "shro-2002"


def meta(**overrides):
    base = {"full_name": f"{OWNER}/x", "owner": {"login": OWNER, "type": "User"}, "private": False,
            "visibility": "public", "fork": False}
    return {**base, **overrides}


def test_should_accept_public_owned_non_fork_repo():
    assert_in_scope(meta(), OWNER)


@pytest.mark.parametrize("overrides, message", [
    ({"owner": {"login": "acme-corp", "type": "Organization"}}, "owned by"),
    ({"owner": {"login": OWNER, "type": "Organization"}}, "organisation"),
    ({"private": True}, "not public"),
    ({"visibility": "internal"}, "not public"),
    ({"fork": True}, "fork"),
])
def test_should_reject_out_of_scope_repo(overrides, message):
    with pytest.raises(ScopeError, match=message):
        assert_in_scope(meta(**overrides), OWNER)


@pytest.mark.parametrize("repos", [[], ["acme/x"], ["bad name"], ["a", "a"]])
def test_should_reject_invalid_config_repo_lists(repos):
    with pytest.raises(ScopeError):
        validate_repo_names(OWNER, repos)


def test_should_accept_valid_repo_names():
    validate_repo_names(OWNER, ["KinSync", "proofpath-ai", "a.b_c"])
