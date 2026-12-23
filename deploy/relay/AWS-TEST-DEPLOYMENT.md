# NoLag single AWS test relay + HTTPS coordinator

This bundle targets the existing Stockholm EC2 test instance. It creates no VM, EIP, IAM role or additional AWS instance. The optional CloudShell `open-ports` stage adds only TCP 80/443 and UDP 4434 to the existing instance security group after a typed confirmation; it refuses shared security groups and does not modify SSH or unrelated rules. It runs the UDP relay, a one-device coordinator bound to loopback, and Caddy as the HTTPS front end.

## Network exposure

- UDP 4434: authenticated NoLag relay traffic.
- TCP 80 and 443: Caddy's ACME challenge and HTTPS API.
- TCP 8088: relay health/metrics, loopback only.
- TCP 8090: relay signed-session admin API, loopback only.
- TCP 8091: coordinator HTTP API, loopback only and proxied by Caddy.

Never open TCP 8088, 8090 or 8091. League policy requires signed per-session endpoint grants; the relay denies unprovisioned traffic.

## DNS and HTTPS

Use a public DNS hostname pointing to the current EC2 IPv4. A free hostname such as `<EC2-IP>.nip.io` can be used for a first test. Verify that it resolves to the EC2 address before deploying. Caddy automatically obtains and renews a trusted certificate when public DNS and inbound TCP 80/443 work. Keep the Caddy data directory persistent.

## Recommended AWS CloudShell sequence

The repository includes `aws-cloudshell-setup.sh`, which stages the AWS changes with separate typed confirmations. Run it from AWS CloudShell in the intended account:

```bash
curl -fsSL https://raw.githubusercontent.com/YakoubBatouche/NoLag/feature/route-measurements/deploy/relay/aws-cloudshell-setup.sh -o aws-cloudshell-setup.sh
bash aws-cloudshell-setup.sh preflight
bash aws-cloudshell-setup.sh backup
bash aws-cloudshell-setup.sh open-ports
bash aws-cloudshell-setup.sh deploy
```

The script defaults to the existing NoLag EC2 instance in `eu-north-1`; review the account/instance shown by `preflight`. The backup stage creates multi-volume EBS snapshots and waits for them to complete (storage charges apply). The next stage opens only TCP 80/443 and UDP 4434, after a typed confirmation. The deploy stage requires the instance to be online in Systems Manager and the immutable GHCR image to be anonymously pullable. It uses SSM Run Command and does not need an SSH private key. It will not modify IAM, stop/reboot/resize the instance or create an EIP.

The relay image is published by GitHub Actions for pushes to `feature/route-measurements`. After the first publish, make `nolag-relay` **Public** in the package settings only if you accept public access to the relay image. A public GHCR package can be pulled anonymously; GitHub warns that public visibility cannot be reversed to private. See [GitHub package visibility settings](https://docs.github.com/en/packages/learn-github-packages/configuring-a-packages-access-control-and-visibility) and [Container registry documentation](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry). Package settings: https://github.com/users/YakoubBatouche/packages/container/package/nolag-relay/settings.

[Systems Manager Run Command](https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command.html) can manage online EC2 managed nodes without SSH; AWS states Run Command on EC2 has no additional charge. The instance must be SSM-managed and its role must have `AmazonSSMManagedInstanceCore`; this helper deliberately does not edit IAM. See the [SSM setup requirements](https://docs.aws.amazon.com/en_en/systems-manager/latest/userguide/run-command-setting-up.html).

The script prints the HTTPS coordinator URL and the one-time pairing code after deployment. The code expires 12 hours after setup. Pair one PC before expiry. Keep the pairing code private.

## Install on the existing instance (manual fallback)

After a same-account restorable EBS snapshot and a recovery path are verified, install Docker Engine and Compose if needed. Then:

```bash
sudo install -d -m 0700 /etc/nolag
sudo install -d -m 0700 -o 65532 -g 65532 /var/lib/nolag/coordinator
sudo install -d -m 0700 -o 1000 -g 1000 /var/lib/nolag/caddy-data /var/lib/nolag/caddy-config
sudo install -d -m 0755 /opt/nolag/relay
sudo install -m 0644 deploy/relay/compose.yaml /opt/nolag/relay/compose.yaml
sudo install -m 0644 deploy/relay/Caddyfile /opt/nolag/relay/Caddyfile
sudo install -m 0755 deploy/relay/deploy.sh /opt/nolag/relay/deploy.sh
sudo install -m 0644 deploy/relay/policy.example.json /etc/nolag/relay-policy.json
sudo install -m 0600 deploy/relay/.env.example /etc/nolag/relay.env
sudoedit /etc/nolag/relay.env
```

Set `NOLAG_RELAY_IMAGE_TAG` to an immutable published `sha-<40 hex>` tag. Generate separate 32-byte values for `NOLAG_RELAY_ADMIN_TOKEN` and `NOLAG_COORDINATOR_PAIRING_CODE` using `openssl rand -hex 32`. Set the current EC2 public IPv4 plus `:4434`, and your HTTPS hostname. Set `NOLAG_COORDINATOR_PAIRING_EXPIRES_UNIX` to a Unix timestamp 12 hours in the future (for example, `date -u -d '+12 hours' +%s`). The coordinator refuses expired pairing codes and will not accept an expiry more than 24 hours away. If GHCR is private, either choose the public-package route described above or authenticate Docker securely on the host using a GitHub token with `read:packages`; never paste that token into chat or commit it.

## Generate the signing key on the server

Pull the selected immutable relay image and generate the Ed25519 keypair on AWS:

```bash
sudo docker pull ghcr.io/yakoubbatouche/nolag-relay:<immutable-sha-tag>
sudo docker run --rm --network none --user 0 --volume /etc/nolag:/etc/nolag:rw --entrypoint /usr/local/bin/nolag-relay-keygen ghcr.io/yakoubbatouche/nolag-relay:<immutable-sha-tag> --private-key /etc/nolag/coordinator-private.hex --public-key /etc/nolag/coordinator-public.hex
sudo chown 65532:65532 /etc/nolag/coordinator-private.hex
sudo chmod 0400 /etc/nolag/coordinator-private.hex
sudo cat /etc/nolag/coordinator-public.hex
```

Copy only the public key into `NOLAG_COORDINATOR_PUBLIC_KEY`. Never copy the private key off the server.

## AWS security group and deployment

Only after the backup and recovery path are verified, allow inbound UDP 4434 and TCP 80/443 in the existing security group. Leave SSH as it is. Do not open 8088, 8090 or 8091. The deployment script never edits AWS networking.

After DNS resolves to the current EC2 public IPv4, run `sudo /opt/nolag/relay/deploy.sh`. It validates the strict session-only policy, secret formats, loopback binds, immutable image tag, DNS and signing-key permissions before starting. It checks relay health and HTTPS `/v1/health`.

## Pair and test

In NoLag Account, enter the HTTPS origin and one-time pairing code. The coordinator accepts one device and stores only a SHA-256 hash of the device token. The Windows service stores the token and public verification key in the protected machine registry.

Start League Practice Tool and enter the game until the FLOW observer has seen public UDP game endpoints. Then press Connect. Each fresh signed session lasts up to two hours and permits only the exact observed IP:port endpoints. If none have been observed, NoLag refuses to guess.

This is one AWS Stockholm relay, not a worldwide best-route optimizer. Relay probes measure the PC-to-relay path; actual League ping must be compared in Practice Tool against direct routing. The existing `t3.micro` has 1 GiB RAM and is a test host, not a production relay. No improvement is claimed yet.
