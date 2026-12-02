import json
import pytest
from security.audit_log import AuditIntegrityError, AuditLog

def test_audit_detects_tampering_and_refuses_append(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path, fsync=False)
    log.record("test", value=1)
    assert log.verify()
    entry = json.loads(path.read_text().strip())
    entry["data"]["value"] = 2
    path.write_text(json.dumps(entry) + "\n")
    assert not log.verify()
    with pytest.raises(AuditIntegrityError):
        AuditLog(path, fsync=False)

def test_audit_rejects_malformed_lines(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("not-json\n")
    with pytest.raises(AuditIntegrityError):
        AuditLog(path, fsync=False)
