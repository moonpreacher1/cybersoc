# Lab 8 — Using Honeypots for Malware Analysis

## 8.1 Objective

Gain skills in detecting attacks and analysing malware using honeypots.

## 8.2 Procedure

Reference materials: Awesome Deception, Awesome Honeypots.

* Set up a server with a direct IP address, Debian or Ubuntu x86_64 (latest
  version). Free cloud-provider tiers are sufficient (Digital Ocean / Azure via
  GitHub Student Developer Pack, GCP Free Tier, Amazon Free Tier, Azure free
  account).
* Install honeypots, one per class: (1) a vulnerable SSH service; (2) a
  vulnerable DBMS; (3) a vulnerable IoT device or ICS/SCADA critical-
  infrastructure component.
* Obtain and analyse 3–4 malware samples from detected attacks. Develop a Python
  3 script that detects deployed honeypots by behavioural analysis and
  distinguishes them from OS services on the list.

## 8.3 Tasks

1. OS list for comparison with honeypots (latest stable version at the time of
   the lab): Debian stable; Ubuntu Server; Oracle Linux; **FreeBSD**; OpenBSD;
   Windows 10 with the built-in OpenSSH server.

## Scripts

| Script | Purpose |
|--------|---------|
| [`scripts/honeypot_detect.py`](scripts/honeypot_detect.py) | Behavioural fingerprinting of Cowrie (SSH), mysql-honeypotd and GasPot (ICS) vs. a real FreeBSD host |

> **Note:** target IPs and credentials in the script are placeholders — fill
> them in before running.

---

## Work Log

Among the suggested services, chose **AWS**. Set up on Ubuntu with 25 GB of
storage.

![](media/image1.png)
![](media/image2.png)

Created a key for connecting.

![](media/image3.png)

Moved it to Kali and used it to connect to the server.

![](media/image4.png)
![](media/image5.png)

Updated the system and created a swap file.

![](media/image6.png)
![](media/image7.png)

Check:

![](media/image8.png)

Since the server has only 1 GB of RAM, created and activated a 4 GB swap. To run
the honeypots, installed Docker.

![](media/image9.png)
![](media/image10.png)

Configured the AWS Security Group inbound-traffic rules.

![](media/image11.png)

Chose one honeypot per class.

### 1 — Cowrie

![](media/image12.png)

Changed the administrative SSH port from 22 to 2222 to free port 22 for the
honeypot.

![](media/image13.png)

Downloaded and ran the Cowrie SSH honeypot with Docker; checked the container
state and logs.

![](media/image14.png)

Verified functionality with a test SSH connection — there is a log about the
connect/disconnect.

### 2 — GasPot

![](media/image15.png)

Cloned from the repo, set up the configuration and verified it from another
terminal.

![](media/image16.png)
![](media/image17.png)

Available not only locally — used the server IP.

### 3 — mysql-honeypotd

![](media/image18.png)

Installed and verified functionality.

![](media/image19.png)
![](media/image20.png)

### Results

Cowrie received several samples.

![](media/image21.png)

Copied 4 samples to a folder on Kali.

![](media/image22.png)

All the other downloaded files were empty or had minor artefacts from the
commands the bot entered to probe the honeypot, e.g.:

![](media/image23.png)

The second honeypot shows the attackers' IPs (many of them).

![](media/image24.png)

And the third:

![](media/image25.png)

GasPot recorded reconnaissance from dozens of external IPs; some attackers sent a
correct command.

### Sample analysis

Checked the files.

![](media/image26.png)

Three of four are archives, all containing a file with the same name. After
unpacking, the hashes do not match — likely different builds of one family.

![](media/image27.png)

**First sample:**

![](media/image28.png)
![](media/image29.png)

The file headers are stripped; the compiler signature is not visible. Entropy is
6.2 and it reports "not packed (78%)", so the sample is not packed or encrypted.

VirusTotal:

![](media/image30.png)

The description shows it is a Monero miner; the comments describe a ready-made
miner with built-in libraries.

`bulk_extractor`:

![](media/image31.png)

The miner uses external IP services (`ipgrab.io`, `ipinfo.io`, `ip.seeip.org`,
`inet-ip.info`, `api.ipify.org`, `checkip.amazonaws.com`, `ident.me`). There is
also a Discord webhook — a likely channel for communicating with the malware's
admin.

**Second sample:**

![](media/image32.png)
![](media/image33.png)

Written in **Go**, and like the first, not packed or encrypted.

![](media/image34.png)

It uses a Telegram-bot call and paths to nginx web servers, specifically the
config reference `/etc/nginx/conf.d/*.conf`.

VirusTotal:

![](media/image35.png)

Detection 2/63, banner "trojan" — the sample is probably very fresh. The two
other archived samples follow the same pattern. All three samples arrived from
the same IP on the server.

![](media/image36.png)
![](media/image37.png)

The search yielded nothing.

### Honeypot-detection script

Installed FreeBSD, enabled the SSH service and allowed password and root login.

![](media/image38.png)

Connected to it from Kali.

![](media/image39.png)

**Script** ([`scripts/honeypot_detect.py`](scripts/honeypot_detect.py)):

![](media/image40.png)

Imports, target list, and a function that checks whether the server accepts wrong
passwords.

![](media/image41.png)

Checks the targets: reads the banner (exits if not SSH), then tests passwords;
for FreeBSD it also reads from a wordlist, prompts for the password, runs
commands and prints the result.

![](media/image42.png)

Check of the second target: connects three times, reads the greeting packet; if
`thread_id` is the same every time, it is a honeypot, since MySQL always issues a
new number.

![](media/image43.png)

Check of the third: connects twice to the GasPot port and sends the ATG
protocol command `\x01I20100\n` (a tank-inventory request). If the response
contains `IN-TANK INVENTORY`, it concludes it is GasPot, since a real service
would not answer this way.

Execution result:

![](media/image44.png)

All three honeypots were detected. Entering the FreeBSD password established a
connection and performed a step-by-step command check.

---

## Conclusion

Three honeypots (Cowrie SSH, mysql-honeypotd, GasPot ICS) were deployed on an AWS
Ubuntu host behind a Security Group. Cowrie captured four malware samples — a
headerless Monero miner using external-IP services and a Discord webhook, and a
fresh Go trojan using a Telegram bot and nginx paths. A behavioural Python script
reliably distinguished each honeypot from a real FreeBSD host by its tell-tale
responses: accepting any credentials (Cowrie), a constant MySQL `thread_id`
(mysql-honeypotd), and the ATG `IN-TANK INVENTORY` reply (GasPot), whereas the
real FreeBSD rejected false authentication and gave a genuine shell.
