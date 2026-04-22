"""
Test that verifies digest authentication works correctly when the server
does not specify an algorithm in the WWW-Authenticate challenge header.
Per RFC 2069/2617, the default algorithm should be MD5.
"""
import httpx


def test_digest_auth_default_algorithm_is_md5():
    """
    When a server sends a Digest WWW-Authenticate challenge without specifying
    an algorithm, httpx should default to MD5 as per RFC 2617/2069.
    This test uses the RFC 2069 example values to verify the correct response
    hash is computed.
    """
    auth = httpx.DigestAuth(username="Mufasa", password="CircleOfLife")
    request = httpx.Request("GET", "https://www.example.com/dir/index.html")

    # Start the auth flow
    flow = auth.sync_auth_flow(request)
    request = next(flow)

    # Simulate a 401 response with no algorithm specified in the challenge
    headers = {
        "WWW-Authenticate": (
            'Digest realm="testrealm@host.com", '
            'nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", '
            'opaque="5ccc069c403ebaf9f0171e9517f40e41"'
        )
    }
    response = httpx.Response(
        content=b"Auth required", status_code=401, headers=headers, request=request
    )
    request = flow.send(response)

    auth_header = request.headers["Authorization"]

    # The response hash should be computed using MD5 (the RFC default)
    assert 'response="1949323746fe6a43ef61f9606e7febea"' in auth_header

    # The algorithm field should indicate MD5
    assert "algorithm=MD5" in auth_header
