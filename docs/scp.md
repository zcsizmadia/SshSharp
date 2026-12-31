# File transfer (SCP)

`using SshSharp.Scp;` adds SCP transfers to `SshClient`. They run the server's `scp` program (as `scp -t` to receive, `scp -f`
to send), so they work wherever `scp` does, including servers without SFTP.

## Files

```csharp
using SshSharp.Scp;

await client.UploadFileAsync("report.csv", "/srv/reports/2024-05.csv");
await client.DownloadFileAsync("/var/log/app.log", "app.log");

// An existing directory as the target keeps the other side's file name.
await client.UploadFileAsync("report.csv", "/srv/reports/");
await client.DownloadFileAsync("/var/log/app.log", Path.GetTempPath());
```

## Streams

```csharp
await using var source = File.OpenRead("backup.tar");
await client.UploadAsync(source, "/backups/backup.tar");     // the length comes from the stream, or pass length: for one that cannot seek

using var memory = new MemoryStream();
await client.DownloadAsync("/etc/os-release", memory);
```

## Directories

```csharp
// Like scp -r: the directory becomes the target when that does not exist, or goes inside it when it does.
await client.UploadDirectoryAsync("site", "/var/www/site", new SshScpOptions { Preserve = true });
await client.DownloadDirectoryAsync("/var/log/app", "logs");
```

Only regular files are sent, as `scp` sends them. `UploadFileAsync` throws an `IOException` for a FIFO, socket or device file (or a
link to one), and `UploadDirectoryAsync` skips them: opening a FIFO would wait for a writer, which no cancellation can stop.

A tree may be 64 directories deep, the top one included, in both directions <span class="badge text-bg-primary">1.5</span>, as in OpenSSH 10.7's `scp`. A deeper one stops
the transfer where the limit is reached: a download with an `SshException` (`TransferFailed`), an upload with an `IOException`.

## Options and progress

```csharp
var options = new SshScpOptions
{
    Preserve = true,                                 // scp -p: modification and access times, and permission bits
    FileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite, // 0600, for uploads whose mode is not preserved
    Progress = new Progress<SshScpProgress>(p => Console.Write($"\r{p.Path}: {p.BytesTransferred}/{p.TotalBytes}")),
};
await client.UploadFileAsync("secrets.env", "/etc/app/secrets.env", options, cancellationToken);
```

## Errors and safety

A failed transfer (a missing file, permission denied, a server without `scp`) throws an `SshException` with
`SshFailureReason.TransferFailed` and the server's own message.

SCP runs `scp` on the server through the server's shell, and the remote path is part of that command. By default SshSharp passes it
as one single-quoted word, so spaces and special characters are safe with the shells sshd uses on Unix-like servers (`sh`, `bash`,
`zsh`, `fish`, `tcsh`).

`SshScpOptions.PathQuoting` (1.3) writes it for other servers: `None` sends it unquoted, for network devices (Cisco IOS, MikroTik
RouterOS) that read the line themselves, and `DoubleQuote` double-quotes it, for OpenSSH for Windows with `cmd.exe`. Both refuse,
with `ArgumentException` and before anything is sent, a path they cannot carry safely. See
[Network devices and Windows servers](how-to/transfer-files-scp.md#network-devices-and-windows-servers).

```csharp
// Cisco IOS: "scp -f nvram:startup-config", no quotes.
await router.DownloadFileAsync("nvram:startup-config", "startup-config.txt", new SshScpOptions { PathQuoting = SshScpPathQuoting.None });

// OpenSSH for Windows with cmd.exe: scp -t -- "C:\Reports\May 2024\report.csv".
await windows.UploadFileAsync("report.csv", @"C:\Reports\May 2024\report.csv", new SshScpOptions { PathQuoting = SshScpPathQuoting.DoubleQuote });
```

> [!WARNING]
> Windows OpenSSH servers run commands through `cmd.exe` by default, or PowerShell when configured so, and neither reads the default
> quoting as a POSIX shell does. `cmd.exe` does not treat single quotes as quotes at all, so a path with `&` in it runs what follows
> as a command. PowerShell does, but escapes a quote inside them differently, so a path with a `'` in it can end the quoted word
> and run a command. Either runs as the logged-in user. On such a server set `PathQuoting = SshScpPathQuoting.DoubleQuote`, which
> refuses the characters either shell would act on, and pass only remote paths you control. For a path that comes from user input
> or another untrusted source, use [SFTP](sftp.md), which sends paths as data and runs no shell.

When downloading, every name the server sends must be a single path component (no `/`, `\`, `:`, `.`, `..` or control characters),
and a download accepts exactly one top file or directory: a hostile server cannot write outside the target or slip in extra files
(CVE-2019-6111). When the local path is an existing directory, that top name must also be exactly the one you asked for (the last
component of the remote path), so the server cannot pick another file there to replace, such as `.bashrc`. Inside a directory
you download, the names are the server's. Permission bits from the server are applied without set-id or sticky bits, and only with `Preserve`; a
private file is then private from its first byte. Without `Preserve`, it gets this machine's default permissions, usually readable by
everyone.

## Tracing and metrics

Each `UploadFileAsync`, `UploadAsync`, `DownloadFileAsync` and `DownloadAsync` is a span (`SshSharp.Scp.Upload` or
`SshSharp.Scp.Download`) tagged with the bytes it moved, and each directory transfer is one (`SshSharp.Scp.UploadDirectory` or
`SshSharp.Scp.DownloadDirectory`) tagged with its bytes, files and directories. The `sshsharp.scp.bytes` metric counts the file
data as it moves, by direction. Paths are never recorded: add them to a span of your own if your policy allows. See
[Tracing and metrics](diagnostics.md#tracing-and-metrics).

## See also

- [Transfer files with SCP](how-to/transfer-files-scp.md)
- [File transfer (SFTP)](sftp.md#sftp-or-scp): which to choose
