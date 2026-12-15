"""Isolate only the IdP transport for signed, disposable ServiceOps browser JWTs."""
from types import SimpleNamespace

import httpx
import jwt


def install_serviceops_identity_fixture(auth, public):
    auth._keys = lambda issuer: SimpleNamespace(
        get_signing_key_from_jwt=lambda token: SimpleNamespace(key=public))

    def userinfo(request):
        issuer, audience = auth.oidc_settings()
        if request.method != "GET" or str(request.url) != issuer + "/oidc/v1/userinfo":
            return httpx.Response(404)
        if request.headers.get("Cache-Control") != "no-cache":
            return httpx.Response(400)
        bearer = request.headers.get("Authorization", "")
        if not bearer.startswith("Bearer "):
            return httpx.Response(401)
        try:
            claims = jwt.decode(bearer[7:], public, algorithms=["RS256"], issuer=issuer,
                                audience=audience, options={"require": ["sub", "exp", "iat", "iss", "aud"]})
        except jwt.PyJWTError:
            return httpx.Response(401)
        return httpx.Response(200, json=claims)

    # Replace the auth module's provider transport only; all other HTTP service
    # clients, real JWT validation, tenant/role checks and DB operations stay live.
    auth.httpx = SimpleNamespace(
        Client=lambda **kwargs: httpx.Client(transport=httpx.MockTransport(userinfo), **kwargs),
        RequestError=httpx.RequestError,
    )
