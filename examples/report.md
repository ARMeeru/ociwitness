# ociwitness report

- run: 1798563122611228625-217
- started: 1798563122
- finished: 1798563125
- host: kernel 6.12.109, cgroup v2 (cgroupfs driver), SELinux disabled
- probe: ociwitness-probe 0.1.0 sha256:0b713286a7b40a5428c4d07328bc5a112fff3f67211fe1eb82300e8a0b111213

## Runtimes

| name | path | version | sha256 | built-in list | self-test |
|---|---|---|---|---|---|
| runc | /usr/bin/runc | runc version 1.6.1 commit: 1.fc45 spec: 1.3.0 go: go1.27.5-X:nodwarf5 libseccomp: 2.6.1 libpathrs: 0.2.7 | 654c6f25fcf02a83f113dda1eebb15566881efcba0644077e3acfe9df75b12c4 | runc 1.6.1 (verified) | pass |
| crun | /usr/bin/crun | crun version 1.32 commit: c5854df6fcc308c181a2381db570f953935132c3 rundir: /run/crun spec: 1.0.0 +SYSTEMD +SELINUX +APPARMOR +CAP +SECCOMP +EBPF +CRIU +LIBKRUN +WASM:wasmedge +JSON_C | d86c855920965a671f2740f4ecc9b55b5270d5cf1cc0e30d17d5aa4baa0183e4 | crun 1.32 (verified) | pass |
| youki | /usr/bin/youki | youki version: 0.9.0 commit: 0.9.0-75e71b2c7e2901e8987dc63db6c075f51c13d373 spec: 1.1.0 rustc: 1.99.1 | 0db04cc1110f54f6a68d31b4b5c95fde17e68259075e96f7bc013d169635c010 | youki 0.9.0 (verified) | pass |

## fixture: mknod-deny-under-allow-all

Explicit mknod deny under an allow-all rule

refs: youki-dev/youki#3911

rules:   allow a *:* rwm, deny b 8:0 m

| probe | runc 1.6.1 | crun 1.32 | youki 0.9.0 |  |
|---|---|---|---|---|
| mknod b 8:0 † | denied (EPERM) | allowed | allowed |  <- differs |
| mknod b 8:1 † | allowed | allowed | allowed |  |

† covered by a built-in allow rule: runc, crun, youki

## fixture: wildcard-allow-with-hole

Hole in a wildcard char allow

refs: youki-dev/youki#3911

rules:   deny a *:* rwm, allow c *:* rwm, deny c 10:229 rwm

| probe | runc 1.6.1 | crun 1.32 | youki 0.9.0 |  |
|---|---|---|---|---|
| open r /dev/fuse (c 10:229) | rejected | denied (EPERM) | denied (EPERM) |  <- differs |
| open r /dev/ociwitness-c-3-0 (c 3:0) | rejected | allowed (ENXIO) | allowed (ENXIO) |  <- differs |

## fixture: wildcard-deny-after-specific-allow

Wildcard char deny after a specific allow

refs: youki-dev/youki#3911

rules:   deny a *:* rwm, allow c 10:229 rwm, deny c *:* rwm

| probe | runc 1.6.1 | crun 1.32 | youki 0.9.0 |  |
|---|---|---|---|---|
| open r /dev/fuse (c 10:229) | allowed | denied (EPERM) | denied (EPERM) |  <- differs |
| open r /dev/ociwitness-c-3-0 (c 3:0) | denied (EPERM) | denied (EPERM) | denied (EPERM) |  |
