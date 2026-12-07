# OpenClaw

An OpenClaw agent records its actions through the
[local seal and verify server](../seal-server/README.md), using the skill in
[`capsule-seal/`](capsule-seal/SKILL.md).

1. Start the server, as its README says.
2. Install the skill from a checkout of this repository:

   ```bash
   openclaw skills install /path/to/capsule-emit/examples/openclaw/capsule-seal
   ```

3. If the server is not at `http://localhost:8042`, set `CAPSULE_SEAL_URL` in
   the environment the agent's commands run in.
4. Ask the agent to do something consequential and to record it, then to verify
   the record it made.

Upgrading from the earlier copy of this server: if the directory you start it
from holds `capsule_ledger.jsonl`, the server warns at startup and says how to
keep one history.
