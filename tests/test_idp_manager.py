import jwt
import pytest
from bento_lib.auth.permissions import P_QUERY_DATA
from fastapi.testclient import TestClient

from bento_authorization_service.config import Config, get_config
from bento_authorization_service.idp_manager import BaseIdPManager, IdPManagerBadAlgorithmError, get_idp_manager
from bento_authorization_service.policy_engine.evaluation import BentoPolicyEngine

from . import shared_data as sd
from .conftest import MockIdPManager


def test_base_idp_manager(idp_manager: BaseIdPManager):
    assert idp_manager.debug  # debug mode in mock IdPManager
    assert idp_manager.initialized  # MockIdPManager comes pre-initialized
    assert idp_manager.get_supported_token_signing_algs() == sd.TEST_IDP_SUPPORTED_TOKEN_SIGNING_ALGOS
    assert idp_manager.get_permitted_token_signing_algs() == sd.TEST_IDP_SUPPORTED_TOKEN_SIGNING_ALGOS - frozenset(
        sd.TEST_DISABLED_TOKEN_SIGNING_ALGOS
    )


def test_get_idp_manager(logger):
    assert isinstance(get_idp_manager(get_config(), logger), BaseIdPManager)
    assert get_idp_manager(Config(token_audience=("a", "b")), logger).audience == ("a", "b")


@pytest.mark.asyncio
async def test_multiple_audiences(logger):
    idp_manager = MockIdPManager(
        logger, "", ("account", "other"), frozenset(sd.TEST_DISABLED_TOKEN_SIGNING_ALGOS), True
    )
    assert (await idp_manager.decode(sd.make_fresh_david_token_encoded(audience="other")))["aud"] == "other"
    with pytest.raises(jwt.InvalidAudienceError):
        await idp_manager.decode(sd.make_fresh_david_token_encoded(audience="third"))


@pytest.mark.asyncio
async def test_token_without_exp(idp_manager: BaseIdPManager):
    # e.g., a back-channel logout token: must not be accepted as a never-expiring bearer token
    td = {k: v for k, v in sd.make_fresh_david_token().items() if k != "exp"}
    with pytest.raises(jwt.MissingRequiredClaimError):
        await idp_manager.decode(jwt.encode(td, sd.TEST_TOKEN_SECRET, sd.TEST_TOKEN_SIGNING_ALG))


# noinspection PyUnusedLocal
@pytest.mark.asyncio
async def test_invalid_token_algo(pe: BentoPolicyEngine, logger, test_client: TestClient, db_cleanup):
    # should throw exception (using HS256)
    with pytest.raises(IdPManagerBadAlgorithmError):
        await pe.evaluate(
            (sd.RESOURCE_PROJECT_1,),
            (P_QUERY_DATA,),
            sd.make_fresh_david_disabled_alg_encoded(),
            None,
            logger,
        )
