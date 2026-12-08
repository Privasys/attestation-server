# Installing the Attestation Server on OVH Cloud

This guide walks through deploying the Privasys Attestation Server on an
OVH Cloud instance with Intel DCAP support, fronted by Caddy for automatic HTTPS.

---

## 1. Create the instance

In the OVH Cloud Manager, create a Public Cloud instance.
The server only verifies quotes — it does **not** need to run inside a TEE itself.
A small general-purpose instance is sufficient (e.g. `b3-8`, 2 vCPUs / 8 GB RAM,
Ubuntu 24.04). Choose a region close to your workloads (e.g. `GRA11`, `SBG5`).

Make sure the instance has a public IP and that TCP ports **80** and **443** are
open in the security group (required by Caddy for automatic HTTPS).

## 2. System prerequisites

```bash
sudo apt update
sudo apt install -y git nodejs npm cracklib-runtime openssl \
  libsgx-dcap-quote-verify libsgx-dcap-default-qpl libsgx-dcap-ql-dev
```

## 3. Install Intel PCCS (from source)

> **Note (2026-08):** a local PCCS is optional. Production Privasys deployments
> skip this step entirely and point the QPL straight at Intel PCS API v4 -- see
> [bootstrap-production.sh](bootstrap-production.sh). If you do run a PCCS, use
> **version 1.27 or later**: Intel PCS API v3 has reached end of life, and older
> PCCS releases still call it (they serve stale v3 collateral until it expires,
> then return `410 GONE`).

The official Debian package has a known issue
([intel/confidential-computing.tee.dcap.pccs#37](https://github.com/intel/confidential-computing.tee.dcap.pccs/issues/37)),
so build from the standalone repository instead.

```bash
# Create the system user
sudo useradd --system --shell /bin/false pccs || true

# Prepare the directory structure
sudo mkdir -p /opt/intel/sgx-dcap-pccs/{db,logs,private}

# Clone and build
git clone https://github.com/intel/confidential-computing.tee.dcap.pccs.git ~/pccs-source
cd ~/pccs-source/service
sudo ./install.sh          # choose option 1 to ignore npm audit warnings

# Deploy to the system directory
sudo cp -r ~/pccs-source/service/* /opt/intel/sgx-dcap-pccs/
sudo chown -R pccs:pccs /opt/intel/sgx-dcap-pccs
```

### Generate the PCCS self-signed certificate

```bash
sudo openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
  -keyout /opt/intel/sgx-dcap-pccs/private/private.pem \
  -out    /opt/intel/sgx-dcap-pccs/private/file.crt \
  -subj   "/C=US/ST=CA/L=SantaClara/O=Intel/CN=localhost"

sudo chmod 700 /opt/intel/sgx-dcap-pccs/private
sudo chmod 600 /opt/intel/sgx-dcap-pccs/private/*
```

### Configure and start PCCS

```bash
# Set your Intel PCS API key in the config
sudo nano /opt/intel/sgx-dcap-pccs/config/default.json

# Initialise the database
sudo -u pccs node /opt/intel/sgx-dcap-pccs/pccs_server.js --setup

# Install and start the systemd service
sudo cp /opt/intel/sgx-dcap-pccs/pccs.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pccs
```

### Verify PCCS is running

```bash
curl -kv https://localhost:8081/sgx/certification/v4/rootcacrl
```

You should see hex-encoded CRL data in the response.

## 4. Install Go

```bash
wget https://go.dev/dl/go1.22.4.linux-amd64.tar.gz
sudo tar -C /usr/local -xzf go1.22.4.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.profile
source ~/.profile
```

## 5. Build the Attestation Server

```bash
git clone https://github.com/Privasys/attestation-server.git ~/attestation-server
cd ~/attestation-server
go build -o dist/attestation-server ./src/
```

## 6. Create the systemd service

Create `/etc/systemd/system/attestation-server.service`:

```ini
[Unit]
Description=Privasys Attestation Server
After=network.target pccs.service

[Service]
Type=simple
WorkingDirectory=/home/ubuntu/attestation-server
Environment=OIDC_ISSUER=https://auth.example.com
ExecStart=/home/ubuntu/attestation-server/dist/attestation-server
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Replace `https://auth.example.com` with your OIDC provider URL.

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now attestation-server
sudo systemctl status attestation-server
```

See [docs/authentication.md](../docs/authentication.md) for the full OIDC setup guide.

## 7. Set up Caddy as a reverse proxy

```bash
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
  | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
  | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update && sudo apt install caddy
```

Edit `/etc/caddy/Caddyfile` (replace the domain with your own):

```caddyfile
attestation.example.com {
    # TLS 1.3 only.
    tls {
        protocols tls1.3
    }

    reverse_proxy /* localhost:8080

    log {
        output file /var/log/caddy/access.log
    }
}
```

```bash
sudo systemctl restart caddy
```

Caddy will automatically obtain a Let's Encrypt certificate for the domain.

## 8. Test

```bash
curl -X POST https://attestation.example.com/ \
  -H "Authorization: Bearer <OIDC_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"quote": "<base64-encoded-quote>"}'
```
