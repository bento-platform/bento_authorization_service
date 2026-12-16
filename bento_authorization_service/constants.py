from typing import Literal

from bento_lib.service_info.constants import SERVICE_GROUP_BENTO
from bento_lib.service_info.helpers import build_bento_service_type

from bento_authorization_service import __version__

__all__ = [
    "BENTO_SERVICE_KIND",
    "SERVICE_GROUP",
    "SERVICE_ARTIFACT",
    "SERVICE_TYPE",
    "ClientIdClaim",
    "STANDARD_CLIENT_ID_CLAIMS",
]

BENTO_SERVICE_KIND = "authorization"

SERVICE_GROUP = SERVICE_GROUP_BENTO
SERVICE_ARTIFACT = BENTO_SERVICE_KIND

SERVICE_TYPE = build_bento_service_type(SERVICE_ARTIFACT, __version__)

# Claims which may hold a token's client ID. Never allow claims users can set (e.g., preferred_username): a user could
# then take a client's grants.
ClientIdClaim = Literal["azp", "client_id", "aud"]
# Standard claims holding a token's client ID: azp (OpenID Connect) and client_id (RFC 9068 JWT access tokens).
STANDARD_CLIENT_ID_CLAIMS: tuple[ClientIdClaim, ...] = ("azp", "client_id")
