"""Delegate access-token verification to an authenticated OIDC introspection endpoint.

Never decode an unverified JWT or trust caller-supplied authorization claims.
"""
from dataclasses import dataclass
import time
import math
from urllib.parse import urlparse

import httpx


class InvalidToken(Exception):
    pass


class IdentityUnavailable(Exception):
    pass


@dataclass(frozen=True)
class Principal:
    subject: str
    client_id: str
    kind: str
    scopes: frozenset[str]


@dataclass(frozen=True)
class IdentitySettings:
    issuer: str
    introspection_url: str
    client_secret: str
    audience: str = 'identitybridge-api'
    local_demo: bool = False

    def __post_init__(self):
        for url in (self.issuer, self.introspection_url):
            parsed = urlparse(url)
            if parsed.username or parsed.password or parsed.fragment or parsed.query:
                raise ValueError('Invalid identity URL')
            if parsed.scheme != 'https' and not (
                self.local_demo and parsed.scheme == 'http' and
                parsed.hostname in {'localhost', '127.0.0.1', 'keycloak'}
            ):
                raise ValueError('HTTPS required except for explicit local demo')
        if not self.client_secret or len(self.client_secret) < 24:
            raise ValueError('A nontrivial introspection client secret is required')


class Introspector:
    def __init__(self, settings: IdentitySettings, transport=None):
        self.settings = settings
        self.transport = transport

    def verify(self, token: str) -> Principal:
        if not token or len(token) > 8192 or any(c.isspace() for c in token):
            raise InvalidToken()
        try:
            with httpx.Client(timeout=3.0, follow_redirects=False, trust_env=False,
                              transport=self.transport) as client:
                response = client.post(self.settings.introspection_url,
                    auth=(self.settings.audience, self.settings.client_secret),
                    data={'token': token, 'token_type_hint': 'access_token'})
                response.raise_for_status()
                claims = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise IdentityUnavailable() from exc
        if not isinstance(claims, dict) or claims.get('active') is not True:
            raise InvalidToken()
        now = time.time()
        expiry = claims.get('exp')
        if (not valid_epoch(expiry) or expiry <= now or
                claims.get('iss') != self.settings.issuer):
            raise InvalidToken()
        if 'nbf' in claims and (not valid_epoch(claims['nbf']) or claims['nbf'] > now):
            raise InvalidToken()
        aud = claims.get('aud')
        if isinstance(aud, str):
            aud = [aud]
        if not isinstance(aud, list) or self.settings.audience not in aud:
            raise InvalidToken()
        # Keycloak access tokens introspect as token_type=Bearer; ID/refresh tokens do not.
        if claims.get('token_type') != 'Bearer' or claims.get('typ', 'Bearer') != 'Bearer':
            raise InvalidToken()
        subject = claims.get('sub')
        client_id = claims.get('client_id')
        if claims.get('azp', client_id) != client_id:
            raise InvalidToken()
        if not isinstance(subject, str) or not subject or len(subject) > 128:
            raise InvalidToken()
        if not isinstance(client_id,str) or client_id not in {'identitybridge-web', 'report-worker', 'identity-provisioner'}:
            raise InvalidToken()
        scope = claims.get('scope', '')
        if not isinstance(scope, str):
            raise InvalidToken()
        kind = 'human' if client_id == 'identitybridge-web' else 'workload'
        return Principal(subject, client_id, kind, frozenset(scope.split()))


def valid_epoch(value):
    # Bounded interoperable JSON numeric timestamps; no bool, NaN, infinity or enormous int.
    return type(value) in (int,float) and 0 <= value <= 2**53 and math.isfinite(value)
