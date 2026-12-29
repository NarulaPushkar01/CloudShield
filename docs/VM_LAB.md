# Connect two or three Windows/Linux VMs

1. Put your VMs and the Docker host on an isolated host-only network. Find the host adapter IP with `ipconfig`. For the examples below, replace `192.168.56.1` with that IP. Permit inbound TCP 3001 in the host firewall from your VM subnet.
2. In PowerShell in the extracted project, launch the CloudShield stack. If port 3001 is occupied, bind to another free port or stop the previous frontend. Keep the existing volumes.

```powershell
powershell -ExecutionPolicy Bypass -File .\start-cloudshield.ps1 -BindIP 192.168.56.1 -Port 3001
docker compose -f docker-compose.cloudshield.yml ps
docker compose -f docker-compose.cloudshield.yml exec dashboard-api python scripts/manage_user.py pushkar --tenant local --role admin
```

Use the last command only if this is a fresh stack. It prompts privately for the password. From each guest, verify that `http://192.168.56.1:3001/api/ready` responds, then sign in using the same origin. The isolated lab uses private HTTP. Kafka, Redis and Elasticsearch stay on the Docker network. Use HTTPS and authenticated infrastructure outside the lab.

3. In **VM Endpoints**, enroll each VM with a unique hostname and its OS. Copy `agents/endpoint_agent.py` and `agents/config.example.json` to each guest. Rename the config to `config.json` and save that VM's one-time token in a private file called `agent.token`. Use a separate spool file per VM. Example config:

```json
{"server":"http://192.168.56.1:3001","os":"linux","token_file":"agent.token","spool":"agent-state.db","interval":5,"lab_http":true}
```

4. On Linux, run `python3 endpoint_agent.py config.json` from the agent folder with an account that can read the journal. On Windows, use `"os":"windows"` and run `python endpoint_agent.py config.json` with an account that can read the selected Event Log channels. Windows defaults to Security, System, Application and PowerShell Operational. Set `channels` to the subset available on your guest. Windows process creation events require that auditing to be enabled.
5. Open each VM’s detail page and confirm its own heartbeat, logs and alerts. Compare search and outcome filters across guests. Use an ordinary local sign-in or system activity to check that native records arrive. Stop one agent and verify it goes offline after 90 seconds without affecting the other agents.

The agent starts from a recent five-minute window and stores native cursors and queued events locally. If a journal cursor is lost or a Windows channel's record IDs reset, preserve the old spool and configure a new spool path. Heartbeat confirms communication. Agent errors indicate unreadable channels or failed delivery. On Kafka admission the server acknowledges a durable receipt, while indexing and alerting follow asynchronously.

Use **Attack Chains** to inspect pending Kafka and Elasticsearch delivery. Check the detector, Redis and API logs if the backlog grows. Rotate a VM token from its detail page if needed, then replace the token on that guest.
