import io
from email.message import Message
from unittest.mock import patch
import pytest
from sca.firebase_check import check_firebase, target_url

class Response(io.BytesIO):
    def __init__(self, body, code):
        super().__init__(body)
        self.code = code
        self.headers = Message()

@pytest.mark.parametrize("kind,target,path,body,code,outcome", [
 ("rtdb","https://owned.firebaseio.com","",b'{"users":true}',200,"anonymous_operation_allowed"),
 ("rtdb","https://owned.firebaseio.com","",b'null',200,"anonymous_operation_allowed"),
 ("rtdb","https://owned.firebaseio.com","",b'{"error":"Permission denied"}',401,"anonymous_operation_denied"),
 ("storage_list","owned.appspot.com","",b'{}',200,"anonymous_operation_allowed"),
 ("storage_metadata","owned.appspot.com","test.txt",b'{"name":"test.txt","bucket":"owned.appspot.com"}',200,"anonymous_operation_allowed"),
 ("storage_list","owned.appspot.com","",b'{"error":{"message":"denied"}}',403,"anonymous_operation_denied"),
 ("storage_metadata","owned.appspot.com","missing",b'{}',404,"not_found_or_unavailable"),
 ("firestore","owned-project","users/test",b'{"name":"projects/owned-project/databases/(default)/documents/users/test"}',200,"anonymous_operation_allowed"),
 ("rtdb","https://owned.firebaseio.com","",b'<html>proxy</html>',200,"inconclusive"),
])
def test_anonymous_evidence(kind,target,path,body,code,outcome):
 with patch("sca.firebase_check.build_opener") as op:
  op.return_value.open.return_value=Response(body,code)
  result=check_firebase(kind,target,path)
  request=op.return_value.open.call_args.args[0]
  assert request.get_method() == "GET"
  assert not request.has_header("Authorization")
  assert "token=" not in request.full_url and "key=" not in request.full_url
 assert result["outcome"]==outcome
 assert result["authenticated"] is False

@pytest.mark.parametrize("url",["http://owned.firebaseio.com","https://127.0.0.1","https://owned.firebaseio.com.evil.invalid","https://owned.firebaseio.com?auth=secret"])
def test_untrusted_targets_rejected(url):
 with pytest.raises(ValueError): target_url("rtdb",url)

def test_document_and_file_need_exact_paths():
 with pytest.raises(ValueError): target_url("firestore","owned-project","users")
 with pytest.raises(ValueError): target_url("storage_metadata","owned.appspot.com","")
 assert "%2F" in target_url("storage_metadata","owned.appspot.com","folder/file.txt")



def test_discovery_uses_actual_resources_and_drops_download_tokens():
 from sca.firebase_check import discover_targets
 targets=discover_targets({"firebase":{"database_urls":["https://owned.firebaseio.com"],"storage_buckets":["owned.appspot.com"]},"endpoints":[{"url":"https://firebasestorage.googleapis.com/v0/b/owned.appspot.com/o/folder%2Ffile.txt?alt=media&token=secret"}]})
 assert len(targets)==3
 assert targets[-1]["path"]=="folder/file.txt"
 assert "token=" not in str(targets)
 assert discover_targets({"firebase":{"auth_domain":"owned.firebaseapp.com","project_id":"123456"}})==[]


@pytest.mark.parametrize("code,body,outcome",[(206,b"x","anonymous_content_read_confirmed"),(403,b'{"error":{"message":"denied"}}',"anonymous_content_read_denied"),(402,b'{"error":{"message":"billing"}}',"billing_blocked_inconclusive"),(200,b"","inconclusive")])
def test_bounded_content_probe(code,body,outcome):
 from sca.firebase_check import check_storage_content
 with patch("sca.firebase_check.build_opener") as op:
  op.return_value.open.return_value=Response(body,code)
  result=check_storage_content("owned.appspot.com","folder/file.jpg")
  req=op.return_value.open.call_args.args[0]
  assert req.get_header("Range")=="bytes=0-0"
  assert not req.has_header("Authorization")
  assert "token=" not in req.full_url
 assert result["outcome"]==outcome
 if code==206: assert result["bytes_retained"]==1
 if code==402: assert result["provider_reason"]=="billing"


def test_collection_probe_requires_actual_collection_path():
 assert target_url("firestore_collection","owned-project","users").endswith("/users?pageSize=1")
 with pytest.raises(ValueError): target_url("firestore_collection","owned-project","users/person")
 from sca.firebase_check import discover_targets
 found=discover_targets({"endpoints":[{"url":"https://firestore.googleapis.com/v1/projects/owned-project/databases/(default)/documents/users"}]})
 assert found[0]["kind"]=="firestore_collection"
