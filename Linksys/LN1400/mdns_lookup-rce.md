# Linksys LN1400 — Unauthenticated root command execution via forged mDNS TXT record in mdns_lookup

**Firmware:** 1.0.14.216698  
**Component:** `/usr/sbin/mdns_lookup` (DNS-SD resolve callback at offset `0x10874`)  
**CWE:** CWE-78 (OS Command Injection); secondary CWE-121 (Stack-based Buffer Overflow)  
**Authentication:** None; attacker must be on the same LAN/L2 segment  
**Attack vector:** LAN / L2 adjacent via mDNS (`224.0.0.251:5353`); WAN exposure not verified  
**Reported by:** lianwubuwu

## Summary

`/usr/sbin/mdns_lookup` is started automatically by the vendor boot chain in the factory-default unconfigured mode (and in Slave mode). It registers a DNS-SD resolve callback for `master._omsg._tcp.local` (`_omsg._tcp.local`) through `libdns_sd.so`/`mdnsd`.

When a resolve result arrives, the callback copies the network-supplied mDNS TXT record into a fixed-size stack buffer, but its filtering only skips backslashes and hex-escapes control characters. Shell metacharacters such as `;` are left intact. The callback then formats:

```text
sysevent set omsg::location <TXT content>
```

into a command buffer and calls `system()`. Because `mdns_lookup` runs as root, an attacker on the LAN can send a forged mDNS response whose TXT value is `X;id>/dev/console` and execute commands as root without authentication.

The same callback uses fixed-size stack buffers for the escaped TXT string and the command string; a longer TXT value overflows adjacent stack data (secondary CWE-121). The PoC uses a short 17-byte TXT value and does not rely on the stack overflow.

## Root cause

Target binary analysis (`/usr/sbin/mdns_lookup`, ARM32 little-endian, stripped, Partial RELRO, NX, no stack canary, no PIE at base `0x10000`):

- `main` at `0x105a8` loads the resolve callback (`0x10874`) and calls `DNSServiceResolve(..., "master", "_omsg._tcp", "local", 0x10874, 0)` at `0x105e0`.
- Callback at `0x10874` receives the DNS-SD result; the TXT data passed from `libdns_sd` is parsed at `0x10924`..`0x1098c`:
  - `0x1094c`: only skips `\` (`0x5c`);
  - `0x10958`: hex-escapes only characters below `0x1f`;
  - `0x10964`: writes the result with `sprintf` into a fixed-size stack buffer (approximately 24 bytes);
  - `0x10984`: `sprintf(cmd, "sysevent set omsg::location %s", escaped_data)` into another fixed-size stack buffer (approximately 64 bytes);
  - `0x1098c`: calls `system(cmd)`.

Ghidra decompilation shows the equivalent flow:

```c
sprintf(&escaped[i], "%c", c);           /* or "\\x%02X" for control bytes */
...
sprintf(cmd, "sysevent set omsg::location %s", &escaped[1]);
system(cmd);
```

No shell escaping or validation is applied to the TXT content before `system()`. A `;` in the TXT value terminates the intended `sysevent set` command and starts attacker-controlled shell commands.

Startup path in the vendor firmware:

- `/etc/system_defaults`: `$smart_mode::mode=0` (Unconfigured) and `$mdnsd_enabled=1`;
- `/etc/system/once`: `sysevent set system-start`;
- `/etc/init.d/service_mdnsd.sh`: on `lan-started`, starts `/sbin/mdnsd` and sets `mdnsd-status started`;
- `/etc/init.d/service_node-mode.sh`: on `mdnsd-status started`, starts `/usr/sbin/mdns_lookup &` for mode 0 (Unconfigured) and mode 1 (Slave); mode 2 (Master) starts `mdns_register` instead.

## Proof of Concept

From a host on the same LAN/L2 segment as the router, send a forged mDNS response to `224.0.0.251:5353` with:

- PTR: `_omsg._tcp.local.` -> `master._omsg._tcp.local.`
- SRV: `master._omsg._tcp.local.` -> port `1883`, target `ln1400fake.local.`
- TXT: `X;id>/dev/console`
- A: `ln1400fake.local.` -> attacker IP

A minimal sender (also saved as `mdns_send.py` in the local evidence package) builds the four response records and sends the response repeatedly:

```python
# payload = b"X;id>/dev/console"
# PTR _omsg._tcp.local. -> master._omsg._tcp.local.
# SRV master._omsg._tcp.local. -> ln1400fake.local.:1883
# TXT master._omsg._tcp.local. = payload
# A ln1400fake.local. = attacker_ip
# DNS flags 0x8400; send to 224.0.0.251:5353
```

On the router, the callback builds:

```text
sysevent set omsg::location X;id>/dev/console
```

and `system()` executes the `sysevent` command followed by `id>/dev/console` as root. The console output is visible in the router serial log:

```text
LookUpMaster call OK.
mDNS lookup is on going...
uid=0(root) gid=0(root)
sysevent get omsg::location = X;id>/dev/console
```

In the test run, the serial log contained zero `uid=0` lines before the forged response and one after it.

## Impact and preconditions

- Unauthenticated attacker on the LAN/L2 segment can execute arbitrary shell commands as root on the router.
- No administrator credentials or user interaction are required.
- Factory-default configuration enables the vulnerable path: `smart_mode::mode=0` and `mdnsd_enabled=1`; mode 1 (Slave) also starts `mdns_lookup`. Mode 2 (Master) runs `mdns_register` instead.
- mDNS is link-local multicast; the attacker must be able to send mDNS traffic to the router's LAN bridge or an equivalent L2 segment. WAN reachability was not verified.
- Physical device testing was not performed.

## Test scope

Testing was performed in a system-level QEMU ARM `virt` emulation with a generic FirmAE ARM kernel (`4.1.17+`). The guest used the unmodified LN1400 `rootfs_pristine` from firmware `1.0.14.216698` and booted through the original `/sbin/init` -> `/etc/system/sysinit` -> `/etc/system/wait` -> `syseventd` -> `/etc/registration.d/*` chain, with no `local-init` or modified start scripts. The virtual router used a single virtio-net interface (`eth0` into `br0`) attached to a host tap; the host acted as the LAN-side attacker at `192.168.1.2`.

The QEMU environment does not include the IPQ9574 Wi-Fi/switch/Bluetooth hardware and has no real syscfg eMMC partition (the vendor scripts fall back to `/tmp/syscfg.db`). These differences affect unrelated hardware services but not the mDNS user-space path: original `mdnsd`, `mdns_lookup`, `libdns_sd.so`, and the boot scripts auto-started `mdns_lookup` and processed the forged mDNS response in the guest.

## Remediation

1. Do not pass network-controlled TXT data to `system()`/`/bin/sh`; build an `execve` argument vector for `sysevent` with the location value as a separate argument.
2. Validate and encode the TXT value for the shell context; reject `;`, backticks, `$`, newlines, and other shell metacharacters.
3. Replace fixed-size `sprintf` writes with bounded `snprintf`/length-checked append operations for the escaped TXT and command buffers.
4. Run `mdns_lookup` with the least privilege necessary, and avoid starting it in unconfigured mode unless required.
5. Restrict or monitor mDNS on the LAN as defense in depth; do not treat mDNS TXT data as trusted input.
