# OpenSSH compatibility

SshSharp behaves as OpenSSH's `ssh` does wherever a library can, and says where it does not. Its behavior has been reviewed
against OpenSSH releases through **10.7**
([#419](https://github.com/zcsizmadia/SshSharp/issues/419)). This page covers behavior: protocol extensions, host key rules,
authentication, and what is left out. For what each `ssh_config` option does, directive by directive, see
[ssh_config directives](ssh-config.md).

- **Same**: behaves as `ssh` does.
- **Differs**: deliberately different, for the reason given.
- **Not supported**: not available.

## Host keys

| OpenSSH behavior | SshSharp | Notes |
|---|---|---|
| `StrictHostKeyChecking`: `yes`, `accept-new`, `ask` and `no` | Same | [Host keys](../host-keys.md) |
| Hashed `known_hosts` lines, `HashKnownHosts` | Same | |
| Host certificates (`@cert-authority`), `CASignatureAlgorithms` | Same | `CASignatureAlgorithms` since 1.2 |
| A certificate from a trusted authority that cannot be used falls back to the plain key | Same (1.2) | Logged as a warning; [Host certificates that cannot be used](../host-keys.md#host-certificates-that-cannot-be-used) |
| `@revoked` lines; one without a port applies on every port | Same (1.2) | As OpenSSH 10.7 ([d62150ded3](https://github.com/openssh/openssh-portable/commit/d62150ded3)); [Revoked host keys](../host-keys.md#revoked-host-keys) |
| A server is asked first for the host key types `known_hosts` has for it, and for its certificate when an authority is trusted | Same (key types since 1.5) | Also with a `^` list, as OpenSSH 10.7; pinned keys count too ([Servers with several host keys](../how-to/verify-host-keys.md#servers-with-several-host-keys)) |
| `RequiredRsaSize` also applies to a host certificate's RSA authority | Same (1.2) | As OpenSSH 10.7 ([409167b833](https://github.com/openssh/openssh-portable/commit/409167b833)) |
| A certificate with more than 256 principals is malformed (`SSHKEY_CERT_MAX_PRINCIPALS`) | Same (1.3) | Host, user and agent certificates; `SshCertificateBuilder` issues at most 256 ([Certificates that are not read](../how-to/certificates.md#certificates-that-are-not-read)) |
| Critical options and extensions out of lexical order, or listed twice | Differs (1.3) | Refused as malformed, as draft-ietf-sshm-cert requires; OpenSSH writes them sorted but does not check the order when it reads them |
| A changed key accepted under `StrictHostKeyChecking no` gets no password, agent, delegated Kerberos ticket or port forwarding | Same (1.2; the ticket since 1.3.1) | [A changed key under `No`](../how-to/verify-host-keys.md#a-changed-key-under-no) |
| `UpdateHostKeys` (`hostkeys-00@openssh.com`, `hostkeys-prove-00@openssh.com`), and the cases where it leaves `known_hosts` alone | Same | The cases follow OpenSSH 10.7 (1.5; 9.2p1 before); a second announcement fails the connection |
| `RevokedHostKeys` (KRLs and key lists), `KnownHostsCommand` | Same | For a port other than 22, `KnownHostsCommand` also runs for the host without the port, to find `@revoked` keys (1.3.1), as in OpenSSH 10.7 ([17759bec1b](https://github.com/openssh/openssh-portable/commit/17759bec1b)) |
| `ssh-keyscan`, and `-O json` for the algorithms a server offers | Same (`-O json` since 1.5) | `SshClient.ScanHostKeysAsync` and `ScanServerAsync`, a typed result instead of JSON ([Scan a server's algorithms](../how-to/scan-servers.md)) |
| `CheckHostIP` | Not supported | Parsed, with no effect |
| `VerifyHostKeyDNS` (SSHFP records) | Differs | Decided against ([Design notes](../design.md)) |
| Default order of host key algorithms | Differs | Ed25519 stays before P-384 and P-521, and the ML-DSA hybrids come last, so a client that pinned a fingerprint is not shown another key ([Algorithms](algorithms.md#host-keys)) |

## Key exchange and transport

| OpenSSH behavior | SshSharp | Notes |
|---|---|---|
| Strict key exchange (`kex-strict-c-v00@openssh.com`, the Terrapin fix) | Same | Always offered |
| `ext-info-c` and `server-sig-algs` | Same | |
| Post-quantum `mlkem768x25519-sha256` and `sntrup761x25519-sha512` | Same | ML-KEM needs .NET 10 or later with platform ML-KEM; `sntrup761x25519-sha512` is managed and available everywhere |
| `ping@openssh.com` and `keepalive@openssh.com` | Same | `SshClient.PingAsync`, keep-alive |
| Delayed compression (`zlib@openssh.com`) | Same | Off by default, as in `ssh` |
| SHA-1, CBC, 3DES, `ssh-dss`, the SHA-1 key exchanges, plain `zlib` | Differs | Left out by design ([Algorithms](algorithms.md)) |
| Default order of key exchange methods, signature algorithms and identity files | Same (1.5) | As OpenSSH 10.7: P-384 and P-521 before Curve25519, `id_rsa` last. The ML-KEM hybrids with NIST curves, which `ssh` lacks, follow `mlkem768x25519-sha256` |

## Authentication and agents

| OpenSSH behavior | SshSharp | Notes |
|---|---|---|
| Host-bound authentication (`publickey-hostbound-v00@openssh.com`) and agent session binding (`session-bind@openssh.com`) | Same | Automatic |
| Agent keys limited to some hosts (`ssh-add -h`, `restrict-destination-v00@openssh.com`) | Same | `SshAgentKeyConstraints.Destinations` |
| FIDO security keys (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, `sk-ecdsa-sha2-nistp384@openssh.com`) | Differs | Through an agent only; there is no `SecurityKeyProvider` ([Keys and the SSH agent](../how-to/agent-and-keys.md)) |
| `PKCS11Provider` | Not supported | Use an agent, or an `SshKeySigner` for a KMS or HSM |
| Credentials and `ProxyJump` hops | Differs | Each hop is offered only its own credentials; the destination's never reach a hop |
| ML-DSA hybrid keys (`ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`): host keys, user keys, certificates, key files, signatures | Same (1.5) | As OpenSSH 10.7. Needs platform ML-DSA; through an agent they work without it (1.4) ([Post-quantum keys](../how-to/agent-and-keys.md#post-quantum-keys)) |
| `touch-required` and `verify-required` in allowed-signers files | Read (1.5) | As OpenSSH 10.7. They apply to FIDO signatures, which SshSharp does not verify and so refuses ([Signing](../signing.md#the-allowed-signers-file)) |

## Configuration

| OpenSSH behavior | SshSharp | Notes |
|---|---|---|
| The first value wins; `Host` and `Match` blocks, `Include`, algorithm lists with `+`, `-` and `^` | Same | [ssh_config directives](ssh-config.md) |
| `%C` hashes each field with its NUL terminator; `%j` is the whole `ProxyJump` specification | Same (1.2) | As OpenSSH 10.7 ([00bc2a1124](https://github.com/openssh/openssh-portable/commit/00bc2a1124), [d71cc75c99](https://github.com/openssh/openssh-portable/commit/d71cc75c99)): every `%C` value changed from 1.1 |
| `Match canonical`, `Match final` and the second pass | Same (1.2) | |
| `Match exec`, `localnetwork`, `sessiontype`, `command` and `tagged` | Same | `exec` runs only with `SshConfigResolveOptions.ExecMatcher` |
| Directives that neither this page nor [ssh_config directives](ssh-config.md) lists | Differs | Parsed into `SshHostConfig.Options`, with no effect |

## Channels, forwarding and SCP

| OpenSSH behavior | SshSharp | Notes |
|---|---|---|
| Local, remote, dynamic (SOCKS) and remote dynamic forwarding; `PermitRemoteOpen` | Same | [Port forwarding](../how-to/port-forwarding.md) |
| Unix socket forwarding (`streamlocal`) | Same | |
| `StreamLocalBindUnlink` removes only a socket | Same (1.5) | As OpenSSH 10.7; before, any file |
| `scp -r` stops at 64 nested directories | Same (1.5) | As OpenSSH 10.7 ([SCP](../scp.md#directories)) |
| Agent forwarding (`auth-agent@openssh.com` and `agent-connect`) | Same | |
| `no-more-sessions@openssh.com` | Same | `SshClient.PreventNewSessionsAsync` |
| `ChannelTimeout`, `ObscureKeystrokeTiming` | Same | |
| A limit on the channels a server opens | Differs | `MaxForwardedConnections` (1,000 by default), agent channels included; `ssh` has no such limit |
| X11 forwarding | Not supported | Can be added if users ask |
| `ControlMaster` multiplexing | Not supported | Within a process, one `SshClient` multiplexes any number of channels ([FAQ](faq.md)) |
| `tun` forwarding | Differs | Decided against ([Design notes](../design.md)) |
| Escape characters, `LocalCommand`, `ForkAfterAuthentication` | Differs | Features of the `ssh` program, not of the protocol: a library has no terminal or process of its own to manage |

## SFTP

| OpenSSH behavior | SshSharp | Notes |
|---|---|---|
| SFTP version 3 with OpenSSH's extensions: `posix-rename`, `statvfs`, `fsync`, `hardlink`, `lsetstat`, `copy-data`, `limits`, `expand-path`, `home-directory` and `users-groups-by-id` | Same | Each used when the server announces it ([SFTP](../sftp.md)) |
| SFTP versions 4 to 6 | Differs | Decided against ([Design notes](../design.md)) |

## Each new OpenSSH release

Every OpenSSH release is reviewed for client-side changes ([#419](https://github.com/zcsizmadia/SshSharp/issues/419)). The review
updates this page, including the release named at the top.
