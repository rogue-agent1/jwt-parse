#!/usr/bin/env python3
"""jwt_parse - JWT token parser, validator, and builder (HS256)."""
import sys, json, hashlib, hmac, base64, time

def b64url_encode(data):
    if isinstance(data, str):
        data = data.encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def b64url_decode(s):
    s += "=" * (4 - len(s) % 4)
    return base64.urlsafe_b64decode(s)

def jwt_encode(payload, secret, algorithm="HS256"):
    header = {"alg": algorithm, "typ": "JWT"}
    h = b64url_encode(json.dumps(header, separators=(",", ":")))
    p = b64url_encode(json.dumps(payload, separators=(",", ":")))
    msg = f"{h}.{p}"
    if algorithm == "HS256":
        sig = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).digest()
    else:
        raise ValueError(f"Unsupported: {algorithm}")
    return f"{msg}.{b64url_encode(sig)}"

def jwt_decode(token, secret=None, verify=True):
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid JWT format")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    if verify and secret:
        msg = f"{parts[0]}.{parts[1]}"
        expected = hmac.new(secret.encode(), msg.encode(), hashlib.sha256).digest()
        actual = b64url_decode(parts[2])
        if not hmac.compare_digest(expected, actual):
            raise ValueError("Invalid signature")
    if verify and "exp" in payload:
        if time.time() > payload["exp"]:
            raise ValueError("Token expired")
    return header, payload

def test():
    secret = "mysecret"
    payload = {"sub": "user123", "name": "Alice", "iat": 1700000000}
    token = jwt_encode(payload, secret)
    assert token.count(".") == 2
    h, p = jwt_decode(token, secret)
    assert h["alg"] == "HS256"
    assert p["sub"] == "user123"
    assert p["name"] == "Alice"
    try:
        jwt_decode(token, "wrongsecret")
        assert False
    except ValueError:
        pass
    h2, p2 = jwt_decode(token, verify=False)
    assert p2["sub"] == "user123"
    expired_payload = {"sub": "user", "exp": 1}
    expired_token = jwt_encode(expired_payload, secret)
    try:
        jwt_decode(expired_token, secret)
        assert False
    except ValueError as e:
        assert "expired" in str(e).lower()
    try:
        jwt_decode("not.a.valid.token", secret)
        assert False
    except ValueError:
        pass
    print("All tests passed!")

if __name__ == "__main__":
    test() if "--test" in sys.argv else print("jwt_parse: JWT parser. Use --test")
