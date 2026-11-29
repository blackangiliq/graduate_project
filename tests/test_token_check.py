import io
from email.message import Message
from unittest.mock import patch
import pytest
from sca.token_check import check_token, detect_provider

class Response(io.BytesIO):
    def __init__(self, body, code):
        super().__init__(body)
        self.code = code
        self.headers = Message()

@pytest.mark.parametrize("provider,token,body,code,outcome", [
    ("github", "ghp_"+"a"*36, b'{"login":"tester"}', 200, "authentication_accepted"),
    ("github", "ghp_"+"a"*36, b'{"message":"Bad credentials"}', 401, "authentication_rejected"),
    ("github", "ghp_"+"a"*36, b'{"message":"rate limit"}', 429, "inconclusive"),
    ("gitlab", "glpat-"+"a"*20, b'{"active":true}', 200, "authentication_accepted"),
    ("gitlab", "glpat-"+"a"*20, b'{"active":false}', 200, "inconclusive"),
    ("slack", "xoxb-"+"a"*20, b'{"ok":false,"error":"invalid_auth"}', 200, "authentication_rejected"),
    ("slack", "xoxb-"+"a"*20, b'{"ok":true}', 200, "authentication_accepted"),
    ("github", "ghp_"+"a"*36, b'<html>error</html>', 200, "inconclusive"),
])
def test_provider_evidence(provider, token, body, code, outcome):
    with patch("sca.token_check.build_opener") as opener:
        opener.return_value.open.return_value = Response(body, code)
        result = check_token(token, provider)
        assert opener.return_value.open.call_count == 1
        request = opener.return_value.open.call_args.args[0]
        assert token not in request.full_url
    assert result["outcome"] == outcome
    assert token not in str(result)
    assert "Failure never establishes safety" in result["interpretation"]

def test_mismatch_and_unknown_never_transmit():
    with patch("sca.token_check.build_opener") as opener:
        with pytest.raises(ValueError):
            check_token("ghp_"+"a"*36, "slack")
        opener.assert_not_called()
    assert detect_provider("some-password") is None
    assert detect_provider("https://hooks.slack.com/services/test") is None
