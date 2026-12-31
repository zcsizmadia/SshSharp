# Scan a server's algorithms

`SshClient.ScanServerAsync` <span class="badge text-bg-primary">1.5</span> asks a server what it supports, without logging in: its
version, the algorithms it offers, what SshSharp would negotiate with it, and its host key. It is OpenSSH 10.7's
`ssh-keyscan -O json` as a typed result.

## When to use

- You keep an inventory of the cryptography your servers use, or have to show one to an auditor.
- You plan a change and want to know which servers it would lock out: requiring a post-quantum key exchange, FIPS mode, or
  dropping an algorithm.
- A connection fails with "No matching ... algorithm" and you want to see what the server has.

To get the host keys themselves, for `known_hosts`, use `ScanHostKeysAsync`
([Get a new server's keys](verify-host-keys.md#get-a-new-servers-keys)): it finds a key of every type, with one connection each.

## Scan one server

[!code-csharp[](../snippets/Scanning.cs#scan-server)]

```mermaid
sequenceDiagram
    participant App as SshSharp
    participant Server
    App->>Server: TCP connection, identification
    Server-->>App: identification
    App->>Server: algorithms SshSharp offers
    Server-->>App: algorithms the server offers
    alt something in common for every part
        App->>Server: key exchange
        Server-->>App: host key and its signature
        Note over App: Negotiated and HostKey are set
    else nothing in common
        Note over App: Negotiated and HostKey are null
    end
    App->>Server: close: no user name, no login
```

| Property | What it holds |
|---|---|
| `ServerIdentification` | The server's version line, such as `SSH-2.0-OpenSSH_10.7` |
| `Offered` | The server's own lists, in its order: `KeyExchange`, `HostKeys`, and the ciphers, MACs and compression of each direction; `HasPostQuantumKeyExchange` and `HasStrictKeyExchange` answer the two common questions |
| `Negotiated` | What SshSharp and the server agreed on, as `client.Algorithms` reports it for a connection; null when they have nothing in common |
| `HostKey` | The key the server presented, with its `Certificate` when it is one; null when `Negotiated` is |

A server that has nothing in common with SshSharp is a result, not an error: in an inventory it is often the one you are looking for.

## Find the servers without a post-quantum key exchange

[!code-csharp[](../snippets/Scanning.cs#scan-post-quantum)]

`HasPostQuantumKeyExchange` is about the server only. It is also true where the scanning machine cannot use the method itself, such as
ML-KEM on .NET 8. To refuse such servers when you connect, see
[Require a post-quantum key exchange](algorithms-and-authentication-order.md#require-a-post-quantum-key-exchange).

## Scan a server behind a jump host

[!code-csharp[](../snippets/Scanning.cs#scan-server-jump)]

## Write the result as JSON

The result has no JSON form of its own. Put the parts you need in a record of yours:

[!code-csharp[](../snippets/Scanning.cs#scan-json-types)]

[!code-csharp[](../snippets/Scanning.cs#scan-json)]

## Options

The options are those of a host key scan, `SshHostKeyScanOptions`:

- **`Timeout`** bounds the scan, connecting included: 5 seconds by default.
- **`FipsMode`** negotiates only what FIPS mode allows, so `Negotiated` is null for a server FIPS mode could not use.
- **`HostKeyAlgorithms`** and **`IncludeCertificates`** choose the host key to ask for.

They decide what is negotiated. `Offered` is what the server sent, whatever the options.

## Notes and pitfalls

- **A scan does not authenticate the server.** The host key's signature is checked, but not whether you trust the key. Someone on the
  path can answer in the server's place, so do not record its key as trusted from a scan alone.
- **Before login only.** Servers can apply other settings per user or address (`Match` in `sshd_config`), and which user keys
  they accept is not in these lists.
- **The markers are in the list.** `Offered.KeyExchange` is as the server sent it, so it can hold `ext-info-s` and
  `kex-strict-s-v00@openssh.com`, which are not key exchange methods.
- **The version line is the server's text.** A comment after the version can hold anything, terminal escapes included: strip control
  characters before you show or log `ServerIdentification`.
- **The names come from the server.** They are printable ASCII without spaces or commas, but may be anything. Encode them as you
  would any input before you put them in HTML or a query.
- **Servers log it, and may count it.** Each scan is a connection without a login. OpenSSH 9.8 and later can shut out an address that
  makes many (`PerSourcePenalties`), and `MaxStartups` limits how many are open at once.

## See also

- [Algorithms](../reference/algorithms.md)
- [Choose algorithms and authentication methods](algorithms-and-authentication-order.md)
- [Verify host keys](verify-host-keys.md)
