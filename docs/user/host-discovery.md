# Host reachability observations

Host reachability checks are an optional section in a versioned scan profile. They are disabled when omitted and accept only fixed ICMP Echo v4/v6, ARP and IPv6 Neighbor Discovery switches. The WebUI records observations on the scan run detail page; CSV is available when the scan's export formats include CSV.

```yaml
host_discovery:
  enabled: true
  icmp_v4: true
  icmp_v6: true
  arp: false
  ndp: false
  max_targets: 64
  timeout_seconds: 2
  max_parallelism: 4
  max_duration_seconds: 30
```

Orion reports a reply, ICMP error, no response, technical error or method not tested. A single unanswered Echo request is shown as 100% loss for that one packet only. No response never means that a host is absent or that a network is unreachable. RTT is recorded only for a reply. This collector does not infer a topology link or combine assets by MAC address.

ARP and NDP are attempted only for a direct local route without a gateway and when the worker has the corresponding `arping` / `ndisc6` executable and permissions. Routed targets are explicitly marked not tested for link-layer discovery. These checks currently run on the central worker; selected remote-probe runs record them as not tested instead of sending traffic from a different vantage point. No raw command, packet capture or response body is stored.
