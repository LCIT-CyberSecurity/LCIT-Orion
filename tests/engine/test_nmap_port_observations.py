from tls_scanner.scanner import tcp_port_observations


def test_nmap_port_states_keep_observed_states_and_no_absence_inference():
    class Scanner(dict):
        def all_hosts(self):
            return list(self)

    scanner = Scanner({
        "192.0.2.5": {"tcp": {
            80: {"state": "open", "reason": "syn-ack", "name": "http"},
            443: {"state": "filtered", "reason": "no-response"},
            8080: {"state": "open|filtered", "reason": "no-response"},
            9000: {"state": "closed", "reason": "reset"},
        }}
    })
    rows = tcp_port_observations(scanner, "selected test ports")
    assert [(row["port"], row["port_state"]) for row in rows] == [
        (80, "open"), (443, "filtered"), (8080, "open|filtered"), (9000, "closed")]
    assert all(row["status"] == "observed" and row["source"] == "Nmap TCP port scan" for row in rows)
    assert all("not assumed closed" in row["coverage"] for row in rows)
