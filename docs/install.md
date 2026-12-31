# Installing seqfilter-gate

Three ways, from easiest for an IT team to most flexible. Every release on the
[releases page](https://github.com/zoranpetrovvrsac-svg/seqfilter/releases) has the files;
check them first with `sha256sum -c SHA256SUMS` (see SECURITY.md).

## 1. Linux package (.deb or .rpm)

| System | File | Install |
| --- | --- | --- |
| Debian 12+, Ubuntu 22.04+ | `seqfilter_<version>_all.deb` | `sudo apt install ./seqfilter_<version>_all.deb` |
| RHEL / Rocky / Alma 8 and 9, Oracle Linux | `seqfilter-<version>-1.noarch.rpm` | `sudo dnf install ./seqfilter-<version>-1.noarch.rpm` |

`apt` and `dnf` also install what the package needs (Python 3.10+, a C compiler, OpenSSL and
zlib development files) from the system's own repositories, so the server needs access to its
usual package mirror. On RHEL 8 and 9, Python 3.11 comes from the AppStream repository
(`python3.11`). Then:

```sh
sudo nano /etc/seqfilter/gate.toml                         # SIEM address, allowed senders
sudo -u seqfilter seqfilter-gate doctor /etc/seqfilter/gate.toml
sudo systemctl enable --now seqfilter-gate seqfilter-console
sudo -u seqfilter seqfilter-console user add admin --role admin --config /etc/seqfilter/gate.toml
```

| Installed | Where |
| --- | --- |
| Commands | `seqfilter`, `seqfilter-gate`, `seqfilter-console` |
| Configuration (kept on upgrade) | `/etc/seqfilter/gate.toml` |
| Archive, console database, build cache | `/var/lib/seqfilter/` |
| Live counters | `/run/seqfilter/stats.json` |
| Services | `seqfilter-gate` (restarts by itself if it stops), `seqfilter-console` |
| Guides | `/usr/share/doc/seqfilter/` |

Both services run as the `seqfilter` user, with a read-only system and no access to home
directories. The gateway may listen on port 514 without root. The console may restart the
gateway after an approved rule change (a polkit rule allows exactly that and nothing else).
Until you set `[siem]`, messages meant for the SIEM go to `/var/lib/seqfilter/siem-test.log`,
so a first test cannot disturb anything. The console listens on `127.0.0.1:8443`; to reach it
from other computers set `console.bind` and `console.tls_cert`/`tls_key` (docs/security.md).

**Upgrade**: install the newer package the same way; running services restart on the new
version and the configuration is kept. **Remove**: `sudo apt remove seqfilter` or
`sudo dnf remove seqfilter`; the archive in `/var/lib/seqfilter` is always kept.

### From a signed repository (fleet installs)

For many servers, publish a signed apt/dnf repository and let `apt`/`dnf` install and verify
the signature. Build the repository from the packages with your release signing key (held only
on the signing host, never committed):

```sh
python packaging/build.py                                  # .deb and .rpm into dist/
python packaging/repo.py --key-id <gpg-key> --base-url https://repo.example.org/seqfilter
```

This signs the packages and writes a signed apt repo (`Release`/`InRelease`/`Release.gpg`) and
a signed dnf repo (`repodata` + `repomd.xml.asc`) under `dist/repo/`, together with the public
key and ready-made client files (`seqfilter.sources`, `seqfilter.repo`) and a `README.md`.
Serve that directory over HTTPS at the `--base-url` you passed; each client imports the public
key once and then installs with its signature checked:

```sh
# Debian/Ubuntu
sudo install -m0644 seqfilter-archive-keyring.asc /usr/share/keyrings/
sudo install -m0644 seqfilter.sources /etc/apt/sources.list.d/
sudo apt-get update && sudo apt-get install seqfilter
# RHEL/Rocky
sudo rpm --import RPM-GPG-KEY-seqfilter
sudo install -m0644 seqfilter.repo /etc/yum.repos.d/
sudo dnf install seqfilter
```

## 2. Virtual machine for Hyper-V (Windows servers)

For organisations that run only Windows servers. `seqfilter-appliance-<version>.vhdx.zip` is a
ready virtual disk: Ubuntu Server 24.04 LTS with seqfilter installed.

1. Unzip it on the Hyper-V host (about 4 GB unpacked; the disk grows as the archive fills).
2. Hyper-V Manager → *New → Virtual Machine*: **Generation 2**, 4 GB memory or more,
   network: the switch your firewalls can reach, *Use an existing virtual hard disk* → the
   `.vhdx`. Before starting: *Settings → Security* → Secure Boot template
   **Microsoft UEFI Certificate Authority**; *Processor*: 2–4.
   With PowerShell:

   ```powershell
   New-VM -Name seqfilter -Generation 2 -MemoryStartupBytes 4GB -VHDPath C:\VMs\seqfilter.vhdx -SwitchName "LAN"
   Set-VMFirmware seqfilter -SecureBootTemplate MicrosoftUEFICertificateAuthority
   Set-VMProcessor seqfilter -Count 4
   Start-VM seqfilter
   ```
3. Sign in on the VM console as `seqadmin` with password `seqfilter`; you must choose a new
   password at once. The screen shows the VM's address.
4. Network: the VM takes an address by DHCP. For a fixed address edit
   `/etc/netplan/50-seqfilter.yaml` (an example is inside) and run `sudo netplan apply`.
5. Continue as in section 1: edit `/etc/seqfilter/gate.toml`, run the self-check, enable the
   services. SSH accepts keys only: add yours from the VM console to
   `/home/seqadmin/.ssh/authorized_keys`. Put the VM in the bank's patching like any Ubuntu
   server (`sudo apt update && sudo apt upgrade`); seqfilter itself is upgraded by installing
   the newer `.deb` as in section 1.

The same file also runs on VMware (convert with `qemu-img convert -O vmdk`) and on KVM/Proxmox.

## 3. Python package

On any Linux with Python 3.10+, a C compiler and OpenSSL/zlib development files:

```sh
pip install seqfilter-<version>-py3-none-any.whl
```

You then create the user, directories and services yourself; `integrations/seqfilter-gate.service`
is an example. Use this for testing or when the organisation packages software itself.
