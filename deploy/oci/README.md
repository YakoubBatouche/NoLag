# Oracle Cloud Free Tier relay host

This is the free-first deployment path for the NoLag relay. It prepares an Oracle Cloud Infrastructure (OCI) Ubuntu VM; it does not create an OCI account, provision a VM, or deploy a live relay on your behalf.

## Free compute target

Oracle's current Always Free allowance includes OCI Ampere A1 compute up to **1,500 OCPU-hours and 9,000 GB-hours per month**, equivalent to a continuously running instance with up to **2 OCPUs and 12 GB RAM**. Always Free compute must be created in the tenancy's **home region**. Capacity is not guaranteed; OCI may return an out-of-host-capacity error. Oracle can reclaim compute instances that meet its published idle-instance criteria.

For an initial NoLag test VM, select:

| Setting | Value |
|---|---|
| Name | `nolag-relay-free` |
| Image | Ubuntu 24.04 LTS (64-bit Arm / AArch64; use the standard Ubuntu image, not Minimal) |
| Shape | `VM.Standard.A1.Flex` |
| OCPUs | 1 |
| Memory | 6 GB |
| Boot volume | 50 GB |
| Public IP | Assign an ephemeral public IPv4 |
| SSH | Your own public key; never enable password login |

One OCPU and 6 GB RAM are comfortably inside the published Always Free monthly quota. You can scale to 2 OCPUs / 12 GB only while staying within the account's free allocation. Make sure the Console displays the **Always Free eligible** label and a zero-cost estimate before creating resources. Do not select a paid shape or paid add-on.

Oracle currently advertises a 30-day trial with US$300 of credits in addition to Always Free resources. The trial credits are not the same as perpetual free capacity. Account verification generally requires valid contact information, a mobile number and a credit/debit card; an authorization hold may appear temporarily. Review Oracle's current signup terms and billing console before provisioning.

Official references:
- [Oracle Cloud Free Tier](https://www.oracle.com/cloud/free/)
- [Always Free resource limits](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)
- [Oracle's idle compute reclamation policy](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm)

## Create the VM in the OCI Console

1. Create one OCI Free Tier account using your own accurate billing and contact details. Choose a European home region with capacity and acceptable latency to Algeria. The home region matters because Always Free compute is provisioned there.
2. Open **Compute → Instances → Create instance**.
3. Choose the Ubuntu 24.04 LTS Arm image and `VM.Standard.A1.Flex`. Configure 1 OCPU and 6 GB memory. If A1 capacity is unavailable, try another availability domain in the same home region; do not select a paid alternative.
4. Place the instance in a public subnet with an ephemeral public IPv4. Upload your SSH public key. Keep the boot volume at 50 GB.
5. Attach a Network Security Group (or carefully edit the subnet security list) with only these inbound rules:
   - TCP 22 from **your current public IP/32** for SSH.
   - TCP 80 and TCP 443 from client networks for the HTTPS coordinator and certificate provisioning.
   - UDP 4434 from the client networks that must reach the relay. For initial tests, this may be `0.0.0.0/0`; narrow it later if possible.
   - Do not add public TCP rules for 8088 (health/metrics) or 8090/8091 (admin/coordinator internals).
6. Leave required outbound traffic enabled for DNS, HTTPS, package updates and relay-to-game UDP. Save the instance's public IP.

Never publish your SSH private key or relay signing key. If OCI cannot allocate A1 capacity, wait or try another availability domain in the chosen home region rather than creating a paid resource.

## Prepare Ubuntu and install Docker

From your computer, use the SSH key and public IP you configured:

```bash
ssh -i /path/to/your-private-key ubuntu@YOUR_VPS_IP
```

Then, on the VM:

```bash
sudo apt-get update
sudo apt-get install -y git
git clone https://github.com/YakoubBatouche/NoLag.git
cd NoLag
sudo bash deploy/oci/bootstrap.sh
```

The bootstrap accepts Ubuntu 24.04 on `arm64` or `amd64`. It installs Docker Engine and the Compose v2 plugin from Docker's official APT repository, enables Docker, installs the NoLag deployment bundle under `/opt/nolag/relay`, and creates protected placeholder configuration under `/etc/nolag`. It is safe to rerun: existing relay environment and policy files are preserved.

Docker's official installation instructions: [Install Docker Engine on Ubuntu](https://docs.docker.com/engine/install/ubuntu/).

## Make the published image pullable

GitHub Container Registry packages can be public or private. For anonymous pulls from a new VPS, open the NoLag relay package settings and set the package visibility to **Public** after reviewing it:

[NoLag relay package settings](https://github.com/users/YakoubBatouche/packages/container/package/nolag-relay)

If you keep the package private, authenticate Docker on the VPS with a GitHub token that has `read:packages`. Never place that token in this repository, in chat, or in a shell command recorded in history.

## Configure secrets and game policy

Edit the relay environment file:

```bash
sudoedit /etc/nolag/relay.env
```

Set:
- `NOLAG_RELAY_ADMIN_BIND=127.0.0.1:8090`
- `NOLAG_RELAY_ADMIN_TOKEN` to a fresh random hexadecimal value from `openssl rand -hex 32`
- `NOLAG_COORDINATOR_PUBLIC_KEY` to the 32-byte Ed25519 public key (64 hex characters) generated by the NoLag provisioner.
- `NOLAG_COORDINATOR_RELAY_ADDRESS` to the VM's assigned public IPv4 address followed by `:4434`.
- `NOLAG_COORDINATOR_REGION_ID` to one lowercase slug matching the actual OCI region you selected and the Region selector in NoLag (for example, `frankfurt` or `paris`).
- `NOLAG_COORDINATOR_DOMAIN` to a DNS name with an A record pointing to the VM's public IPv4 address; Caddy uses it for HTTPS.

Generate the signing keypair on a trusted operator computer using the instructions in [the provisioner guide](../../crates/nolag-provisioner/README.md). Keep the private key offline or in a protected secret store. Copy only the public key to the relay host.

Keep the checked-in `/etc/nolag/relay-policy.json` in strict `sessionDestinationsOnly: true` mode with both global destination and port lists empty. Do not add broad static CIDRs or `0.0.0.0/0`. For each connection, the self-hosted coordinator signs the exact public UDP IP:port endpoints observed for the selected game process; the relay enforces only those signed per-session destinations. This is a single-device test coordinator, not a public account/licensing service.

Once the public key, admin token and verified policy are configured:

```bash
sudo /opt/nolag/relay/deploy.sh
curl --fail http://127.0.0.1:8088/healthz
sudo docker compose --file /opt/nolag/relay/compose.yaml ps
```

The immutable multi-platform image tag is recommended for a controlled test:

```bash
sudo env NOLAG_RELAY_IMAGE_TAG=sha-COMMIT_SHA /opt/nolag/relay/deploy.sh
```

## Verify reachability safely

- UDP 4434 is the NoLag tunnel endpoint.
- TCP 8088, 8090 and 8091 remain loopback-only; never expose them through OCI NSGs or the host firewall.
- If the Ubuntu host firewall is enabled, allow UDP 4434 and TCP 22 there as well. Review firewall rules before changing them.
- The repository's `tools/probe/probe.py` can run a separate HMAC-authenticated UDP echo test on port 4435. If using it, temporarily allow UDP 4435 only from your testing IP, and remove the rule after testing. This probe measures PC-to-VM RTT; it does not prove game traffic is improved.

## Cost and reliability safeguards

- Use only resources explicitly marked **Always Free eligible**. Do not attach paid load balancers, block volumes, reserved IPs or other services.
- Stay within the 200 GB total Always Free block-volume allowance and the A1 monthly compute quota.
- Review the OCI Cost Analysis and billing dashboard after creating the VM. Do not rely on promotional credits for an ongoing free host.
- OCI may reclaim idle Always Free instances under its documented criteria. This is a test host, not a production SLA.
- Delete any resource that shows a non-zero recurring estimate if you do not intend to pay for it.

## What this does not remove

A VM and ARM64 image are only the hosting foundation. A live relay still requires a verified game allowlist, private signing key, admin secret, provisioned session, firewall configuration and an end-to-end Windows game test. The current app still needs physical acceptance testing with the actual WinDivert files and a Windows PC. This guide does not claim those tests have passed.
