# Running the scan on AWS EC2

The full 1M scan runs on one EC2 instance in Krish's AWS account. This covers
launching it with IPv6, installing the tool, checking the network, running in
`tmux`, copying the results off, and deleting everything afterwards.

Never put AWS credentials or private keys in this repo.

## 0. Before you start: a budget alarm

Billing and Cost Management → **Budgets** → Create budget → *Use a template* →
**Monthly cost budget**, e.g. $10, with your email. You get an email when
spending passes 85% and 100% of it.

Expected cost: a t3.small is about $0.02/hour plus about $0.005/hour for its
public IPv4 address, and a 30 GB gp3 disk is about $2.40/month. A week costs a
few dollars. **Don't allocate an Elastic IP.** You don't need one, and one
left unattached keeps costing money.

## 1. Enable IPv6 on the VPC (one time)

The scanner probes IPv6 name-server addresses only if the machine has IPv6.
In the AWS console (VPC service), using the default VPC of the region you'll launch in:

1. **Your VPCs** → select the default VPC → Actions → *Edit CIDRs* →
   **Add new IPv6 CIDR** → *Amazon-provided IPv6 CIDR block* → Save.
2. **Subnets** → pick one subnet of that VPC → Actions → *Edit IPv6 CIDRs* →
   **Add IPv6 CIDR** (a /64 from the block) → Save. Then Actions →
   *Edit subnet settings* → tick **Enable auto-assign IPv6 address** → Save.
3. **Route tables** → the VPC's main route table → *Routes* → Edit →
   **Add route** `::/0` → target: the VPC's **Internet gateway** (`igw-…`) → Save.

## 2. Launch the instance

EC2 → **Launch instance**:

| Setting | Value |
|---|---|
| Region | a US region (e.g. us-east-1 or us-east-2) |
| AMI | **Ubuntu Server 24.04 LTS** (x86_64) |
| Type | **t3.small**. A t3.micro may get CPU-throttled. |
| Key pair | create one (ed25519) and keep the `.pem` file outside the repo |
| Network | the subnet from step 1; **Auto-assign public IP: enable**, **Auto-assign IPv6 IP: enable** |
| Security group | new group. Inbound: **SSH (22) from My IP** only. Outbound: all traffic to `0.0.0.0/0` **and `::/0`** (check the IPv6 rule is there) |
| Storage | **30 GB gp3**, *Delete on termination* = yes. The routing data is ~0.2 GB and the SQLite database ~2 GB for 1M domains. |

Name it e.g. `dnssec-scan`. When it's running, note its public IPv4 address.

```sh
chmod 600 ~/path/to/dnssec-scan.pem
ssh -i ~/path/to/dnssec-scan.pem ubuntu@<public-ipv4>
```

### Give Zohaib access

Zohaib sends his SSH **public** key (`~/.ssh/id_ed25519.pub`, a single line
starting with `ssh-ed25519`). On the instance:

```sh
echo 'ssh-ed25519 AAAA... zohaib' >> ~/.ssh/authorized_keys
```

If his IP differs from yours, add an inbound SSH rule for his IP too (or allow
`0.0.0.0/0` on port 22 for the week; key-only login is still required).

## 3. Install

```sh
sudo apt update
sudo apt install -y git tmux sqlite3 build-essential python3-dev python3-venv
git clone https://github.com/zohaib-q/cse4402-network-security-project.git
cd cse4402-network-security-project
python3 -m venv .venv
./.venv/bin/pip install -e ".[dev,crossval]"   # crossval = DNSViz
./.venv/bin/python -m pytest -q            # offline tests must pass
```

The repo includes `top-1m.csv` (Tranco 94LZ2), so there's nothing to upload.

## 4. Data and network check

```sh
ulimit -n 65535
./.venv/bin/python -m dnssec_scan.prepare_data          # ~2 min; writes data/ + data/manifest.json
./.venv/bin/python -m dnssec_scan.check_network --require-ipv6
```

Every line of `check_network` must say PASS. If the `ipv6_*` lines fail,
recheck step 1 (route `::/0`, the IPv6 address on the instance:
`ip -6 addr show scope global`, and the security group's IPv6 outbound rule).

**Resolver limit:** the VPC's built-in resolver allows about 1024 packets/second
per network interface. The scanner queries authoritative servers directly and
only uses the resolver for name-server hostnames, which it caches. Watch for
resolver timeouts in the logs during the 10k run.

## 5. Test runs, then the full run, in tmux

```sh
tmux new -s scan          # detach: Ctrl-b d    reattach: tmux attach -t scan
cd ~/cse4402-network-security-project
ulimit -n 65535
source .venv/bin/activate
```

Check `python main.py --help` for the exact flags (the database path and
rate limits). The usual form is:

```sh
head -n 1000  top-1m.csv > top-1k.csv
head -n 10000 top-1m.csv > top-10k.csv
python main.py top-1k.csv  -o results-1k.csv  2>&1 | tee logs/run-1k.log
python main.py top-10k.csv -o results-10k.csv 2>&1 | tee logs/run-10k.log
# check both outputs (and send Zohaib the logs), then:
python main.py top-1m.csv  -o results.csv     2>&1 | tee -a logs/run-1m.log
```

(`mkdir -p logs` first.) Use a separate database for each test run so they don't
mix with the full run. The full run resumes from its SQLite database: if it stops,
run the same command again and finished domains are skipped.

### Monitoring

From a second tmux window (`Ctrl-b c`), or a new SSH session:

```sh
sqlite3 <run>.sqlite "SELECT COUNT(*) FROM records"
sqlite3 <run>.sqlite "SELECT status, COUNT(*) FROM records GROUP BY 1 ORDER BY 2 DESC"
sqlite3 <run>.sqlite "SELECT domain, error FROM records WHERE error IS NOT NULL LIMIT 20"
uptime; free -h; df -h /                    # load, memory, disk
ethtool -S ens5 | grep allowance            # non-zero *_exceeded = the instance's network limits
```

A t3.small has CPU credits. If `top` shows high `st` (steal) for a long time,
the instance is being throttled. Turn on *Unlimited* credit mode
(Actions → Instance settings → Change credit specification) or use a t3.medium.

## 6. Copy the results off

From your laptop:

```sh
mkdir -p results && cd results
scp -i ~/path/to/dnssec-scan.pem 'ubuntu@<ip>:cse4402-network-security-project/{results*.csv,*.sqlite,data/manifest.json}' .
scp -i ~/path/to/dnssec-scan.pem -r ubuntu@<ip>:cse4402-network-security-project/logs .
```

Make sure the SQLite file isn't being written (scan finished) before copying it,
or run `sqlite3 <run>.sqlite "PRAGMA wal_checkpoint(TRUNCATE)"` first. Open the
copies on the laptop (row counts match) **before** deleting anything.

Results files are gitignored. Don't commit them.

## 7. Delete everything

1. EC2 → Instances → select → Instance state → **Terminate**.
2. EC2 → **Volumes**: make sure no `available` volume is left. If one is,
   select it → Actions → Delete.
3. EC2 → **Elastic IPs**: there should be none. If there is one, release it.
4. Optional: delete the key pair and the security group.
5. The VPC's IPv6 block costs nothing and can stay.
6. A day later, check Billing → *Bills* that nothing is still running.
