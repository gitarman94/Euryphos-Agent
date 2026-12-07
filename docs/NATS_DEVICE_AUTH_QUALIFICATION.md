# NATS device authentication qualification

This diagnostic is an explicit operator/developer check. It does not enable routine Agent messaging or move heartbeat, inventory, jobs, commands or results from HTTPS.

Run the Agent with `--nats-auth-check` after the device UUID, protected private key and Server-issued certificate have been saved. Configure the broker URL, broker DNS name, dedicated CA, deployment ID and exact broker SPIFFE identity using the `EURYPHOS_AGENT_NATS_*` environment variables already used by one-time enrollment.

The check opens an outbound WSS/TLS connection using only the individual device certificate (no shared bootstrap credential), publishes to that device's check-in subject, subscribes to that device's work subjects, then proves the broker rejects a publish and subscription for a different device UUID.

A successful result proves the live broker auth-callout accepted the certificate and applied the expected device-scoped permissions. It does not claim JetStream delivery, normal Agent message handling, external broker reachability or fleet-scale qualification. Those remain later milestones.