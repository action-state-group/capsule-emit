# OpenClaw

An OpenClaw agent records its actions through the
[local seal and verify server](../seal-server/README.md), using the skill in
[`capsule-seal/`](capsule-seal/SKILL.md).

1. Start the server, as its README says.
2. Install the skill from a checkout of this repository:

   ```bash
   openclaw skills install /path/to/capsule-evidence/examples/openclaw/capsule-seal
   ```

3. Check that the agent's commands can reach the server: from where they run,
   `curl http://localhost:8042/health`. These steps assume they run on the
   server's host; inside a sandbox container `localhost` is the container. If
   the server is somewhere else, set `CAPSULE_SEAL_URL` in that environment.
4. Ask the agent to do something consequential and to record it, then to verify
   the record it made.

Upgrading: if you installed the earlier skill, named `capsule-emit`, remove it
so the agent does not follow its old instructions. If the directory you start
the server from has a `capsule_ledger.jsonl` with records not yet imported, and
`CAPSULE_LEDGER` is unset, the server warns at startup and says how to keep one
history.
