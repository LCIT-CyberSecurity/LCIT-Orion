from orion_app.services.os_identification import identify


def test_uses_existing_service_evidence_and_keeps_ssh_out_of_scope():
    result = identify([
        {"target": "192.0.2.1", "service": "http", "product": "Ubuntu Linux", "version": "22.04", "status": "observed"},
        {"target": "192.0.2.1", "service": "ssh", "product": "OpenSSH", "version": "9.0", "status": "observed"},
    ], ["192.0.2.1"], {"max_targets": 1}, enabled=True)
    assert len(result) == 1
    assert result[0]["family"] == "Linux"
    assert result[0]["version"] == "22.04"
    assert result[0]["status"] == "probable"


def test_keeps_conflicting_hints_ambiguous_and_does_not_infer_silence():
    result = identify([
        {"target": "192.0.2.1", "service": "http", "product": "Ubuntu Linux", "status": "observed"},
        {"target": "192.0.2.1", "service": "http", "product": "Microsoft IIS", "status": "observed"},
    ], ["192.0.2.1", "192.0.2.2"], {"max_targets": 2}, enabled=True)
    assert [row["status"] for row in result[:2]] == ["ambiguous", "ambiguous"]
    assert result[2]["status"] == "not_tested"
    assert result[2]["confidence"] == 0


def test_proxy_hint_is_ambiguous_and_declared_type_remains_declared():
    result = identify([
        {"target": "192.0.2.1", "service": "http", "product": "Ubuntu Linux reverse proxy", "status": "observed"},
    ], ["192.0.2.1"], {"max_targets": 1}, enabled=True,
                existing_observations=[{"target": "192.0.2.1", "device_type": "router", "provenance": "DECLARED", "name": "edge"}])
    assert result[0]["status"] == "ambiguous"
    assert result[1]["status"] == "declared"
    assert result[1]["confidence"] == 1


def test_disabled_and_target_cap():
    assert identify([], ["192.0.2.1"], {}, enabled=False) == []
    result = identify([], ["192.0.2.1", "192.0.2.2"], {"max_targets": 1}, enabled=True)
    assert [row["target"] for row in result] == ["192.0.2.1"]
