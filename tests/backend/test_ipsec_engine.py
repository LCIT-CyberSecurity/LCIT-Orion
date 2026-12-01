from types import SimpleNamespace
from threading import Barrier, Event, Lock, Thread
import time

from orion_app.services.ipsec import evaluate_policy, parse_ike_scan, probe, probe_targets, validate_ipsec_policy, validate_ipsec_profile


POLICY = {"allowed_versions": ["IKEv2"], "allowed_encryption": ["AES_GCM_16"], "allowed_integrity": ["NONE"],
          "allowed_prf": ["PRF_HMAC_SHA2_256"], "allowed_dh_groups": ["ECP_256"]}


def test_profile_validation_requires_safe_udp_ike_configuration():
    validate_ipsec_profile({"ike": {"versions": ["IKEv1", "IKEv2"], "ports": [500, 4500], "timeout_ms": 1000,
                                      "retries": 1, "aggressive_mode": False, "ikev1_transforms": ["7/256,4,1,14"]}})
    try:
        validate_ipsec_profile({"ike": {"versions": ["IKEv1"], "ports": [500], "aggressive_mode": True}})
    except ValueError as error:
        assert "aggressive" in str(error)
    else:
        raise AssertionError("Aggressive Mode must be disabled")


def test_profile_parallelism_is_bounded_and_legacy_profiles_keep_default():
    validate_ipsec_profile({"ike": {"versions": ["IKEv2"], "ports": [500]}})
    for invalid in (0, 17, True, 1.5, "4"):
        try:
            validate_ipsec_profile({"ike": {"versions": ["IKEv2"], "ports": [500], "max_parallelism": invalid}})
        except ValueError as error:
            assert "max_parallelism" in str(error)
        else:
            raise AssertionError(f"Invalid max_parallelism accepted: {invalid!r}")


def test_probe_targets_respects_parallel_limit_and_keeps_input_order():
    for limit in (1, 3):
        barrier = Barrier(limit) if limit > 1 else None
        lock = Lock()
        active = 0
        maximum = 0
        started_count = 0

        def fake_probe(target, version, port, *_):
            nonlocal active, maximum, started_count
            with lock:
                active += 1
                maximum = max(maximum, active)
                started_count += 1
                join_first_wave = barrier is not None and started_count <= limit
            if join_first_wave:
                barrier.wait(timeout=3)
            time.sleep(0.005)
            with lock:
                active -= 1
            return {"status": "timeout", "target": target, "port": port, "ike_version": version}

        results = probe_targets(["slow", "fast", "third", "fourth"], ["IKEv2"], [500], max_parallelism=limit,
                                probe_fn=fake_probe)
        assert maximum == limit
        assert [item["target"] for item in results] == ["slow", "fast", "third", "fourth"]


def test_probe_targets_cancellation_does_not_submit_more_work():
    cancel, started, release = Event(), Event(), Event()
    both_started = Barrier(2)
    calls = 0
    lock = Lock()
    result = []

    def fake_probe(target, version, port, *_):
        nonlocal calls
        with lock:
            calls += 1
        both_started.wait(timeout=4)
        started.set()
        release.wait(timeout=3)
        return {"status": "timeout", "target": target, "port": port, "ike_version": version}

    thread = Thread(target=lambda: result.extend(
        probe_targets([str(i) for i in range(20)], ["IKEv2"], [500], max_parallelism=2, cancel=cancel,
                      probe_fn=fake_probe)))
    thread.start()
    assert started.wait(timeout=2)
    cancel.set()
    release.set()
    thread.join(timeout=3)
    assert not thread.is_alive()
    assert calls == 2
    assert len(result) == 2


def test_ipsec_policy_schema_is_separate_and_explicit():
    validate_ipsec_policy(POLICY)
    try:
        validate_ipsec_policy({"allowed_versions": ["TLSv1.3"]})
    except ValueError:
        pass
    else:
        raise AssertionError("TLS policy cannot be accepted as IPsec policy")


def test_ikev1_and_ikev2_observed_proposals_are_parsed_without_exhaustive_claims():
    for version, port, line in (
        ("IKEv1", 500, "10.0.0.1: Main Mode HDR=(version=1.0) SA=(encryption=AES_CBC hash=SHA256 auth=PSK group=14)"),
        ("IKEv2", 4500, "10.0.0.1: IKE_SA_INIT HDR=(version=2.0) SA=(encryption=AES_GCM_16, key length=256, prf=PRF_HMAC_SHA2_256, integrity=NONE, group=ECP_256)"),
    ):
        obs = parse_ike_scan(line, version, port)
        assert obs["status"] == "observed" and obs["ike_version"] == version
        assert obs["evidence"]["proposal_scope"] == "one response; not an exhaustive list"
        assert obs["proposal"]["encryption"]
        if version == "IKEv2":
            assert obs["proposal"]["prf"] == "PRF_HMAC_SHA2_256" and obs["proposal"]["key_length_bits"] == "256"



def test_ikev2_responder_notification_is_observed_without_claiming_a_proposal():
    line = (
        "172.31.254.20\\tNotify message 17 (INVALID_KE_PAYLOAD) "
        "HDR=(CKY-R=0000000000000000, IKEv2)"
    )
    observation = parse_ike_scan(line, "IKEv2", 500)

    assert observation["status"] == "observed"
    assert observation["ike_version"] == "IKEv2"
    assert observation["exchange"] == "IKE_SA_INIT"
    assert observation["proposal"] == {}
    assert observation["evidence"]["proposal_scope"] == (
        "responder notification; no accepted proposal demonstrated"
    )
    assert evaluate_policy(observation, POLICY) == "indeterminate"


def test_empty_malformed_and_silent_responses_do_not_become_compliant():
    assert parse_ike_scan("", "IKEv2", 500)["status"] == "timeout"
    assert parse_ike_scan("random UDP payload", "IKEv2", 500)["status"] == "timeout"
    obs = parse_ike_scan("HDR=(version=2.0) SA=(broken)", "IKEv2", 500)
    obs["ike_version"] = "IKEv2"
    assert evaluate_policy(obs, POLICY) == "indeterminate"


def test_policy_requires_every_crypto_dimension_and_detects_observed_mismatch():
    complete = {"status": "observed", "ike_version": "IKEv2", "proposal": {
        "encryption": "AES_GCM_16", "integrity": "NONE", "prf": "PRF_HMAC_SHA2_256", "dh_group": "ECP_256"}}
    assert evaluate_policy(complete, POLICY) == "compliant"
    aliases = {"allowed_versions": ["IKEv2"], "allowed_encryption": ["AES-GCM"], "allowed_integrity": ["SHA-256"],
               "allowed_prf": ["PRF-HMAC-SHA2-256"], "allowed_dh_groups": ["MODP-2048"]}
    alias_observation = {**complete, "proposal": {"encryption": "AES_GCM_16", "integrity": "HMAC_SHA2_256_128",
                                                   "prf": "HMAC_SHA2_256", "dh_group": "14:modp2048"}}
    assert evaluate_policy(alias_observation, aliases) == "compliant"
    assert evaluate_policy({**complete, "proposal": {**complete["proposal"], "encryption": "3DES"}}, POLICY) == "non_compliant"
    assert evaluate_policy({**complete, "proposal": {"encryption": "AES_GCM_16"}}, POLICY) == "indeterminate"
    assert evaluate_policy({"status": "indeterminate", "ike_version": "", "proposal": {}}, POLICY) == "indeterminate"


def test_probe_uses_bounded_ikev2_and_nat_t_arguments_and_handles_timeout(monkeypatch):
    monkeypatch.setattr("orion_app.services.ipsec.shutil.which", lambda _: "/usr/bin/ike-scan")
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return SimpleNamespace(returncode=0, stdout="HDR=(version=2.0) SA=(encryption=AES_GCM hash=NONE auth=NONE group=ECP_256)", stderr="")

    monkeypatch.setattr("orion_app.services.ipsec.subprocess.run", fake_run)
    assert probe("192.0.2.1", "IKEv2", 4500, 500, 0)["status"] == "observed"
    assert "--ikev2" in captured["args"] and "--nat-t" in captured["args"]
    assert "--retry=1" in captured["args"] and "--timeout=500" in captured["args"]

    def timeout(*args, **kwargs):
        from subprocess import TimeoutExpired
        raise TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr("orion_app.services.ipsec.subprocess.run", timeout)
    assert probe("192.0.2.1", "IKEv1", 500, 500, 0)["status"] == "timeout"

    monkeypatch.setattr("orion_app.services.ipsec.subprocess.run", fake_run)
    probe("192.0.2.1", "IKEv1", 4500, 500, 0, False, ["7/256,4,1,14"])
    assert "--dport=4500" in captured["args"] and "--nat-t" not in captured["args"]
    assert "--trans=7/256,4,1,14" in captured["args"] and "--ikev2" not in captured["args"]
