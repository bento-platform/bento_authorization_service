import pytest
from pydantic import ValidationError

from bento_authorization_service.config import Config


@pytest.mark.parametrize(
    "value, parsed",
    [
        ("account", ("account",)),  # not valid JSON: must not be decoded as such
        (" a ; b ;", ("a", "b")),
        ("cilogon:oa4mp,2012:/client_id/x;y", ("cilogon:oa4mp,2012:/client_id/x", "y")),  # commas aren't separators
    ],
)
def test_token_audience_env(monkeypatch, value, parsed):
    # Set through the environment, as in production: settings sources may JSON-decode collection fields
    monkeypatch.setenv("TOKEN_AUDIENCE", value)
    assert Config().token_audience == parsed


@pytest.mark.parametrize(
    "var, value",
    [
        ("TOKEN_AUDIENCE", " ; "),
        ("TOKEN_CLIENT_ID_CLAIMS", " ; "),
        ("TOKEN_CLIENT_ID_CLAIMS", "azp;preferred_username"),  # user-settable: a user could take a client's grants
    ],
)
def test_token_settings_invalid_env(monkeypatch, var, value):
    monkeypatch.setenv(var, value)
    with pytest.raises(ValidationError):
        Config()
