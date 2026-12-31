using System.Globalization;
using SshSharp.Sftp;

namespace SshSharp.Scp;

/// <summary>
/// File transfers with SCP (the server's <c>scp</c> program in sink or source mode). Uploads and downloads of single files, streams and
/// whole directories, with progress and cancellation. Names the server sends while downloading are checked: a file or directory name
/// must be a single path component, so nothing is ever written outside the target.
/// </summary>
public static class SshScpExtensions
{
    // ---- uploads ----

    /// <summary>Uploads <paramref name="localPath"/> to <paramref name="remotePath"/> (a file, or an existing directory to put it in).</summary>
    /// <exception cref="SshException">The remote scp refused or failed (<see cref="SshFailureReason.TransferFailed"/>).</exception>
    public static Task UploadFileAsync(this SshClient client, string localPath, string remotePath, SshScpOptions? options = null, CancellationToken cancellationToken = default) =>
        TracedAsync("SshSharp.Scp.Upload", directory: false, () => UploadLocalFileAsync(client, localPath, remotePath, options, cancellationToken));

    private static async Task<ScpTransferred> UploadLocalFileAsync(SshClient client, string localPath, string remotePath, SshScpOptions? options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrEmpty(remotePath);
        ArgumentException.ThrowIfNullOrEmpty(localPath);
        options ??= new SshScpOptions();
        LocalFileType.ThrowUnlessRegularFile(localPath);
        var file = new FileInfo(localPath);
        await using var source = file.OpenRead();
        await using var scp = await ScpChannel.StartAsync(client, options, "-t", remotePath, cancellationToken).ConfigureAwait(false);
        await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
        await SendFileAsync(scp, file.Name, source, file.Length, FileModeOf(file, options), Times(file), remotePath, options, cancellationToken).ConfigureAwait(false);
        await scp.FinishAsync(cancellationToken).ConfigureAwait(false);
        return scp.Transferred;
    }

    /// <summary>
    /// Uploads <paramref name="length"/> bytes of <paramref name="source"/> as the file <paramref name="remotePath"/>. The length is
    /// needed up front (SCP sends it before the data); a seekable stream's remaining length is used when it is null.
    /// </summary>
    /// <exception cref="SshException">The remote scp refused or failed (<see cref="SshFailureReason.TransferFailed"/>).</exception>
    public static Task UploadAsync(this SshClient client, Stream source, string remotePath, long? length = null, SshScpOptions? options = null, CancellationToken cancellationToken = default) =>
        TracedAsync("SshSharp.Scp.Upload", directory: false, () => UploadStreamAsync(client, source, remotePath, length, options, cancellationToken));

    private static async Task<ScpTransferred> UploadStreamAsync(SshClient client, Stream source, string remotePath, long? length, SshScpOptions? options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrEmpty(remotePath);
        ArgumentNullException.ThrowIfNull(source);
        options ??= new SshScpOptions();
        var size = length ?? (source.CanSeek ? source.Length - source.Position : throw new ArgumentException("The length is needed for a stream that cannot seek.", nameof(length)));
        ArgumentOutOfRangeException.ThrowIfNegative(size, nameof(length));
        var name = RemoteFileName(remotePath, options.PathQuoting);
        await using var scp = await ScpChannel.StartAsync(client, options, "-t", remotePath, cancellationToken).ConfigureAwait(false);
        await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
        await SendFileAsync(scp, name, source, size, (int)options.FileMode, null, remotePath, options, cancellationToken).ConfigureAwait(false);
        await scp.FinishAsync(cancellationToken).ConfigureAwait(false);
        return scp.Transferred;
    }

    /// <summary>
    /// Uploads the directory <paramref name="localDirectory"/> and everything in it (<c>scp -r</c>). As with scp, it becomes
    /// <paramref name="remotePath"/> when that does not exist, or a directory inside it when it does.
    /// </summary>
    /// <exception cref="SshException">The remote scp refused or failed (<see cref="SshFailureReason.TransferFailed"/>).</exception>
    public static Task UploadDirectoryAsync(this SshClient client, string localDirectory, string remotePath, SshScpOptions? options = null, CancellationToken cancellationToken = default) =>
        TracedAsync("SshSharp.Scp.UploadDirectory", directory: true, () => UploadLocalDirectoryAsync(client, localDirectory, remotePath, options, cancellationToken));

    private static async Task<ScpTransferred> UploadLocalDirectoryAsync(SshClient client, string localDirectory, string remotePath, SshScpOptions? options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrEmpty(remotePath);
        ArgumentException.ThrowIfNullOrEmpty(localDirectory);
        options ??= new SshScpOptions();
        var root = new DirectoryInfo(localDirectory);
        if (!root.Exists)
        {
            throw new DirectoryNotFoundException($"The directory '{localDirectory}' does not exist.");
        }

        await using var scp = await ScpChannel.StartAsync(client, options, "-r -t", remotePath, cancellationToken).ConfigureAwait(false);
        await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
        await SendDirectoryAsync(scp, root, root.Name, 0, options, cancellationToken).ConfigureAwait(false);
        await scp.FinishAsync(cancellationToken).ConfigureAwait(false);
        return scp.Transferred;
    }

    /// <summary>How many directories deep a tree may be, the top one included, as OpenSSH 10.7's scp limits both directions.</summary>
    private const int MaxDepth = 64;

    private static async Task SendDirectoryAsync(ScpChannel scp, DirectoryInfo directory, string relative, int depth, SshScpOptions options, CancellationToken cancellationToken)
    {
        if (depth >= MaxDepth)
        {
            throw new IOException($"The local tree is deeper than {MaxDepth} levels.");
        }

        if (options.Preserve)
        {
            await scp.SendLineAsync(TimesLine(directory.LastWriteTimeUtc, directory.LastAccessTimeUtc), cancellationToken).ConfigureAwait(false);
            await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
        }

        await scp.SendLineAsync($"D{Octal((int)options.DirectoryMode)} 0 {CheckName(directory.Name)}", cancellationToken).ConfigureAwait(false);
        await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
        // FIFOs, sockets and device files are skipped, as an SFTP directory upload skips them (scp reports each and goes on).
        foreach (var file in directory.EnumerateFiles().Where(f => LocalFileType.IsRegularFile(f.FullName, followLinks: true)).OrderBy(f => f.Name, StringComparer.Ordinal))
        {
            await using var source = file.OpenRead();
            await SendFileAsync(scp, file.Name, source, file.Length, FileModeOf(file, options), Times(file), $"{relative}/{file.Name}", options, cancellationToken).ConfigureAwait(false);
        }

        foreach (var child in directory.EnumerateDirectories().OrderBy(d => d.Name, StringComparer.Ordinal))
        {
            if (child.LinkTarget is not null)
            {
                continue; // like scp: a directory symlink is not followed, so a loop cannot make the transfer endless
            }

            scp.CountDirectory();
            await SendDirectoryAsync(scp, child, $"{relative}/{child.Name}", depth + 1, options, cancellationToken).ConfigureAwait(false);
        }

        await scp.SendLineAsync("E", cancellationToken).ConfigureAwait(false);
        await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task SendFileAsync(ScpChannel scp, string name, Stream source, long length, int mode, (DateTime Modified, DateTime Accessed)? times,
        string reportedPath, SshScpOptions options, CancellationToken cancellationToken)
    {
        if (options.Preserve && times is { } t)
        {
            await scp.SendLineAsync(TimesLine(t.Modified, t.Accessed), cancellationToken).ConfigureAwait(false);
            await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
        }

        await scp.SendLineAsync($"C{Octal(mode)} {length.ToString(CultureInfo.InvariantCulture)} {CheckName(name)}", cancellationToken).ConfigureAwait(false);
        await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
        options.Progress?.Report(new SshScpProgress(reportedPath, 0, length));
        await scp.SendDataAsync(source, length, done => options.Progress?.Report(new SshScpProgress(reportedPath, done, length)), cancellationToken).ConfigureAwait(false);
        await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
    }

    // ---- downloads ----

    /// <summary>
    /// Downloads the remote file <paramref name="remotePath"/> to <paramref name="localPath"/> (a file, or an existing directory to put it
    /// in under the remote name). In an existing directory, the server must send the name <paramref name="remotePath"/> ends in: any other
    /// fails the transfer, before anything is written.
    /// </summary>
    /// <exception cref="SshException">The file does not exist, is a directory, or the transfer failed (<see cref="SshFailureReason.TransferFailed"/>).</exception>
    public static Task DownloadFileAsync(this SshClient client, string remotePath, string localPath, SshScpOptions? options = null, CancellationToken cancellationToken = default) =>
        TracedAsync("SshSharp.Scp.Download", directory: false, () => DownloadLocalFileAsync(client, remotePath, localPath, options, cancellationToken));

    private static async Task<ScpTransferred> DownloadLocalFileAsync(SshClient client, string remotePath, string localPath, SshScpOptions? options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrEmpty(remotePath);
        ArgumentException.ThrowIfNullOrEmpty(localPath);
        options ??= new SshScpOptions();
        await using var scp = await ScpChannel.StartAsync(client, options, "-f", remotePath, cancellationToken).ConfigureAwait(false);
        var sink = new FileSink(localPath, directoryTarget: Directory.Exists(localPath), LastComponent(remotePath, options.PathQuoting), recursive: false, options);
        await ReceiveAsync(scp, sink, options, cancellationToken).ConfigureAwait(false);
        if (sink.Files == 0)
        {
            throw await scp.FailureAsync($"'{remotePath}' was not downloaded.").ConfigureAwait(false);
        }

        return scp.Transferred;
    }

    /// <summary>Downloads the remote file <paramref name="remotePath"/> into <paramref name="destination"/>.</summary>
    /// <exception cref="SshException">The file does not exist, is a directory, or the transfer failed (<see cref="SshFailureReason.TransferFailed"/>).</exception>
    public static Task DownloadAsync(this SshClient client, string remotePath, Stream destination, SshScpOptions? options = null, CancellationToken cancellationToken = default) =>
        TracedAsync("SshSharp.Scp.Download", directory: false, () => DownloadStreamAsync(client, remotePath, destination, options, cancellationToken));

    private static async Task<ScpTransferred> DownloadStreamAsync(SshClient client, string remotePath, Stream destination, SshScpOptions? options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrEmpty(remotePath);
        ArgumentNullException.ThrowIfNull(destination);
        options ??= new SshScpOptions();
        await using var scp = await ScpChannel.StartAsync(client, options, "-f", remotePath, cancellationToken).ConfigureAwait(false);
        var sink = new StreamSink(destination);
        await ReceiveAsync(scp, sink, options, cancellationToken).ConfigureAwait(false);
        if (sink.Files == 0)
        {
            throw await scp.FailureAsync($"'{remotePath}' was not downloaded.").ConfigureAwait(false);
        }

        return scp.Transferred;
    }

    /// <summary>
    /// Downloads the remote directory <paramref name="remotePath"/> and everything in it (<c>scp -r</c>). As with scp, it becomes
    /// <paramref name="localDirectory"/> when that does not exist, or a directory inside it when it does. In an existing directory, the
    /// server must send the name <paramref name="remotePath"/> ends in: any other fails the transfer, before anything is written.
    /// </summary>
    /// <exception cref="SshException">The transfer failed (<see cref="SshFailureReason.TransferFailed"/>).</exception>
    public static Task DownloadDirectoryAsync(this SshClient client, string remotePath, string localDirectory, SshScpOptions? options = null, CancellationToken cancellationToken = default) =>
        TracedAsync("SshSharp.Scp.DownloadDirectory", directory: true, () => DownloadLocalDirectoryAsync(client, remotePath, localDirectory, options, cancellationToken));

    private static async Task<ScpTransferred> DownloadLocalDirectoryAsync(SshClient client, string remotePath, string localDirectory, SshScpOptions? options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentException.ThrowIfNullOrEmpty(remotePath);
        ArgumentException.ThrowIfNullOrEmpty(localDirectory);
        options ??= new SshScpOptions();
        await using var scp = await ScpChannel.StartAsync(client, options, "-r -f", remotePath, cancellationToken).ConfigureAwait(false);
        var sink = new FileSink(localDirectory, directoryTarget: Directory.Exists(localDirectory), LastComponent(remotePath, options.PathQuoting), recursive: true, options);
        await ReceiveAsync(scp, sink, options, cancellationToken).ConfigureAwait(false);
        return scp.Transferred;
    }

    /// <summary>
    /// Runs a transfer in its span (<c>SshSharp.Scp.Upload</c>, <c>Download</c>, <c>UploadDirectory</c> or <c>DownloadDirectory</c>), tagged
    /// with what it moved (the bytes, and for a directory the files and directories too) or, when it fails, <c>error.type</c>. The paths
    /// are not recorded. A directory transfer is one scp run over one channel, so its files are not spans of their own.
    /// </summary>
    private static async Task TracedAsync(string name, bool directory, Func<Task<ScpTransferred>> transfer)
    {
        using var activity = SshTelemetry.StartTransfer(name);
        try
        {
            var moved = await transfer().ConfigureAwait(false);
            activity?.SetTag("ssh.scp.bytes", moved.Bytes);
            if (directory)
            {
                activity?.SetTag("ssh.scp.files", moved.Files);
                activity?.SetTag("ssh.scp.directories", moved.Directories);
            }
        }
        catch (Exception ex)
        {
            SshTelemetry.Failed(activity, ex);
            throw;
        }
    }

    /// <summary>The most errors of a download's source reported in the exception; the rest are only counted.</summary>
    private const int MaxErrors = 20;

    /// <summary>The source side's messages, until it ends: files, directories, times, and errors for files it could not send.</summary>
    private static async Task ReceiveAsync(ScpChannel scp, Sink sink, SshScpOptions options, CancellationToken cancellationToken)
    {
        await scp.SendAckAsync(cancellationToken).ConfigureAwait(false); // ready
        (DateTime Modified, DateTime Accessed)? times = null;
        var errors = new List<string>(); // the first MaxErrors of them: a source can report any number
        var moreErrors = 0L;
        var depth = 0;
        while (true)
        {
            var type = await scp.ReadByteAsync(cancellationToken).ConfigureAwait(false);
            if (type == -1)
            {
                break;
            }

            switch (type)
            {
                case 1 or 2:
                    // A file the source could not send (1), or a fatal error (2); it carries on after 1, so the rest still arrives.
                    var message = ServerText.Clean(await scp.ReadLineAsync(cancellationToken).ConfigureAwait(false));
                    if (errors.Count < MaxErrors || type == 2)
                    {
                        errors.Add(message);
                    }
                    else
                    {
                        moreErrors++;
                    }

                    if (type == 2)
                    {
                        throw new SshException(SshFailureReason.TransferFailed, string.Join(" ", errors));
                    }

                    break;

                case 'T':
                    times = ParseTimes(await scp.ReadLineAsync(cancellationToken).ConfigureAwait(false))
                        ?? throw await scp.FailureAsync("The remote scp sent a malformed time line.").ConfigureAwait(false);
                    await scp.SendAckAsync(cancellationToken).ConfigureAwait(false);
                    break;

                case 'C':
                {
                    var (mode, size, name) = ParseEntry(await scp.ReadLineAsync(cancellationToken).ConfigureAwait(false))
                        ?? throw await scp.FailureAsync("The remote scp sent a malformed file line.").ConfigureAwait(false);
                    var path = sink.Describe(name);
                    var (destination, owned) = sink.OpenFile(name, mode);
                    try
                    {
                        await scp.SendAckAsync(cancellationToken).ConfigureAwait(false);
                        options.Progress?.Report(new SshScpProgress(path, 0, size));
                        await scp.ReadDataAsync(destination, size, done => options.Progress?.Report(new SshScpProgress(path, done, size)), cancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        if (owned)
                        {
                            await destination.DisposeAsync().ConfigureAwait(false);
                        }
                    }

                    await scp.ReadAckAsync(cancellationToken).ConfigureAwait(false);
                    sink.Finish(name, mode, times);
                    times = null;
                    await scp.SendAckAsync(cancellationToken).ConfigureAwait(false);
                    break;
                }

                case 'D':
                {
                    var (mode, _, name) = ParseEntry(await scp.ReadLineAsync(cancellationToken).ConfigureAwait(false))
                        ?? throw await scp.FailureAsync("The remote scp sent a malformed directory line.").ConfigureAwait(false);
                    if (depth >= MaxDepth)
                    {
                        throw new SshException(SshFailureReason.TransferFailed, $"The remote tree is deeper than {MaxDepth} levels.");
                    }

                    sink.EnterDirectory(name, mode, times);
                    if (depth++ > 0)
                    {
                        scp.CountDirectory(); // below the top one, as SftpTransferSummary counts them
                    }

                    times = null;
                    await scp.SendAckAsync(cancellationToken).ConfigureAwait(false);
                    break;
                }

                case 'E':
                    await scp.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                    sink.LeaveDirectory();
                    depth--;
                    await scp.SendAckAsync(cancellationToken).ConfigureAwait(false);
                    break;

                default:
                    throw await scp.FailureAsync($"The remote scp sent an unexpected message (byte {type}).").ConfigureAwait(false);
            }
        }

        if (moreErrors > 0)
        {
            errors.Add($"(and {moreErrors} more errors)");
        }

        if (errors.Count > 0)
        {
            throw new SshException(SshFailureReason.TransferFailed, string.Join(" ", errors));
        }

        await scp.FinishAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Where downloaded entries go.</summary>
    private abstract class Sink
    {
        public int Files { get; protected set; }

        public abstract string Describe(string name);

        /// <summary>Where the file's bytes go, and whether the transfer owns (and so disposes) that stream.</summary>
        public abstract (Stream Stream, bool Owned) OpenFile(string name, int mode);

        public abstract void Finish(string name, int mode, (DateTime Modified, DateTime Accessed)? times);

        public abstract void EnterDirectory(string name, int mode, (DateTime Modified, DateTime Accessed)? times);

        public abstract void LeaveDirectory();
    }

    /// <summary>One file into a caller's stream; anything else is a protocol surprise.</summary>
    private sealed class StreamSink(Stream destination) : Sink
    {
        public override string Describe(string name) => CheckName(name);

        public override (Stream Stream, bool Owned) OpenFile(string name, int mode)
        {
            if (Files++ > 0)
            {
                throw new SshException(SshFailureReason.TransferFailed, "The remote scp sent more than one file.");
            }

            return (destination, false); // the caller's stream stays open
        }

        public override void Finish(string name, int mode, (DateTime Modified, DateTime Accessed)? times)
        {
            // Nothing to set on a stream.
        }

        public override void EnterDirectory(string name, int mode, (DateTime Modified, DateTime Accessed)? times) =>
            throw new SshException(SshFailureReason.TransferFailed, "The remote path is a directory; use DownloadDirectoryAsync.");

        public override void LeaveDirectory() => throw new SshException(SshFailureReason.TransferFailed, "The remote scp ended a directory it never started.");
    }

    /// <summary>
    /// Files and directories on disk under a target. Every name is one checked path component, so writes stay inside the target whatever
    /// the server sends. Inside a target that exists already (<paramref name="directoryTarget"/>), the top name must also be
    /// <paramref name="requestedName"/>, or the server could pick which of the files there to replace.
    /// </summary>
    private sealed class FileSink(string target, bool directoryTarget, string requestedName, bool recursive, SshScpOptions options) : Sink
    {
        private bool _topDirectorySent;
        private readonly Stack<string> _directories = new();
        private readonly Stack<(string Path, int Mode, (DateTime Modified, DateTime Accessed)? Times)> _pendingDirectories = new();
        private string? _lastFile;

        public override string Describe(string name) =>
            _directories.Count == 0 ? CheckName(name) : Path.GetRelativePath(target, Path.Join(_directories.Peek(), CheckName(name)));

        private string FilePath(string name)
        {
            CheckName(name);
            if (_directories.Count > 0)
            {
                return Path.Join(_directories.Peek(), name);
            }

            if (recursive)
            {
                throw new SshException(SshFailureReason.TransferFailed, "The remote path is a file; use DownloadFileAsync.");
            }

            if (Files > 0)
            {
                throw new SshException(SshFailureReason.TransferFailed, "The remote scp sent more than one file.");
            }

            return TopPath(name);
        }

        /// <summary>
        /// Where the requested file or directory itself goes: the target, or inside it when it exists, under the name asked for. The path
        /// is never a pattern (every <see cref="SshScpPathQuoting"/> quotes or refuses wildcards), so scp sends exactly its last component.
        /// </summary>
        private string TopPath(string name)
        {
            if (!directoryTarget)
            {
                return target; // the caller named it; what the server calls it does not matter
            }

            if (!string.Equals(name, requestedName, StringComparison.Ordinal))
            {
                throw new SshException(SshFailureReason.TransferFailed,
                    $"The remote scp sent '{ServerText.Clean(name, 100)}', which is not the name that was requested. To accept any name, download to a local path that does not exist yet.");
            }

            return Path.Join(target, name);
        }

        public override (Stream Stream, bool Owned) OpenFile(string name, int mode)
        {
            var path = FilePath(name);
            Files++;
            _lastFile = path;
            var file = PreservedMode.OpenWrite(path, FileMode.Create, 64 * 1024, Permissions(mode));
            try
            {
                PreservedMode.Restrict(file.SafeFileHandle, Permissions(mode));
                return (file, true);
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }

        /// <summary>The permissions to give what the server sends, or null without <see cref="SshScpOptions.Preserve"/>.</summary>
        private UnixFileMode? Permissions(int mode) => options.Preserve ? (UnixFileMode)mode & PreservedMode.Bits : null;

        public override void Finish(string name, int mode, (DateTime Modified, DateTime Accessed)? times) =>
            Apply(_lastFile!, mode, times, isDirectory: false);

        public override void EnterDirectory(string name, int mode, (DateTime Modified, DateTime Accessed)? times)
        {
            CheckName(name);
            if (!recursive)
            {
                throw new SshException(SshFailureReason.TransferFailed, "The remote path is a directory; use DownloadDirectoryAsync.");
            }

            // The top directory becomes the target, or goes inside it when it exists, as with scp -r.
            string path;
            if (_directories.Count > 0)
            {
                path = Path.Join(_directories.Peek(), name);
            }
            else
            {
                if (_topDirectorySent)
                {
                    throw new SshException(SshFailureReason.TransferFailed, "The remote scp sent more than one directory.");
                }

                path = TopPath(name);
                _topDirectorySent = true;
            }

            PreservedMode.CreateDirectory(path, Permissions(mode));
            _directories.Push(path);
            _pendingDirectories.Push((path, mode, times));
        }

        public override void LeaveDirectory()
        {
            if (_directories.Count == 0)
            {
                throw new SshException(SshFailureReason.TransferFailed, "The remote scp ended a directory it never started.");
            }

            _directories.Pop();
            var (path, mode, times) = _pendingDirectories.Pop();
            Apply(path, mode, times, isDirectory: true); // after its contents, so writing them does not change its time again
        }

        private void Apply(string path, int mode, (DateTime Modified, DateTime Accessed)? times, bool isDirectory)
        {
            if (!options.Preserve)
            {
                return;
            }

            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, (UnixFileMode)mode & PreservedMode.Bits); // the rwx bits only, never set-id or sticky from the server
            }

            if (times is { } t)
            {
                if (isDirectory)
                {
                    Directory.SetLastWriteTimeUtc(path, t.Modified);
                    Directory.SetLastAccessTimeUtc(path, t.Accessed);
                }
                else
                {
                    File.SetLastWriteTimeUtc(path, t.Modified);
                    File.SetLastAccessTimeUtc(path, t.Accessed);
                }
            }
        }
    }

    // ---- protocol helpers ----

    /// <summary>
    /// A name from (or for) a control line must be a single path component: not empty, <c>.</c> or <c>..</c>, without separators (either
    /// kind, whatever this system uses), drive colons or control characters. This is what keeps a malicious server's names inside the target.
    /// </summary>
    internal static string CheckName(string name) => CheckName(name, OperatingSystem.IsWindows());

    /// <summary>
    /// <see cref="CheckName(string)"/>, with Windows' rules too when <paramref name="windows"/> is set: no device names (<c>CON</c>,
    /// <c>NUL</c>, <c>COM1</c>, ..., with or without an extension), which would write to a device instead of a file, and no trailing dot
    /// or space, which Windows strips (so <c>a.</c> would overwrite <c>a</c>).
    /// </summary>
    internal static string CheckName(string name, bool windows)
    {
        if (name.Length == 0 || name is "." or ".." || name.Any(c => c is '/' or '\\' or ':' || char.IsControl(c))
            || (windows && (name[^1] is '.' or ' ' || IsWindowsDeviceName(name))))
        {
            throw new SshException(SshFailureReason.TransferFailed, $"'{ServerText.Clean(name, 100)}' is not an acceptable file name.");
        }

        return name;
    }

    private static bool IsWindowsDeviceName(string name)
    {
        // The part before the first dot decides ("nul.txt" is NUL too); trailing spaces are ignored there as well.
        var stem = name.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
        if (stem is "CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$")
        {
            return true;
        }

        // COM0-COM9 and LPT0-LPT9, including the superscript digits Windows also treats as device numbers.
        return stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal))
            && stem[3] is (>= '0' and <= '9') or '¹' or '²' or '³';
    }

    /// <summary><c>Cmmmm size name</c> or <c>Dmmmm 0 name</c>, without the type letter; null when malformed.</summary>
    internal static (int Mode, long Size, string Name)? ParseEntry(string line)
    {
        var parts = line.Split(' ', 3);
        if (parts.Length != 3 || parts[0].Length is < 3 or > 4 || !parts[0].All(c => c is >= '0' and <= '7')
            || !long.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var size))
        {
            return null;
        }

        return (Convert.ToInt32(parts[0], 8), size, CheckName(parts[2]));
    }

    /// <summary><c>mtime 0 atime 0</c> (seconds since 1970), without the type letter; null when malformed.</summary>
    internal static (DateTime Modified, DateTime Accessed)? ParseTimes(string line)
    {
        var parts = line.Split(' ');
        if (parts.Length != 4 || !long.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var modified)
            || !long.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var accessed)
            || modified > 253402300799 || accessed > 253402300799)
        {
            return null;
        }

        return (DateTime.UnixEpoch.AddSeconds(modified), DateTime.UnixEpoch.AddSeconds(accessed));
    }

    private static string TimesLine(DateTime modified, DateTime accessed) =>
        string.Create(CultureInfo.InvariantCulture, $"T{Seconds(modified)} 0 {Seconds(accessed)} 0");

    private static long Seconds(DateTime time) => Math.Max(0, (long)(time.ToUniversalTime() - DateTime.UnixEpoch).TotalSeconds);

    private static string Octal(int mode) => Convert.ToString(mode & 0xFFF, 8).PadLeft(4, '0');

    private static (DateTime Modified, DateTime Accessed) Times(FileSystemInfo info) => (info.LastWriteTimeUtc, info.LastAccessTimeUtc);

    /// <summary>The source file's permission bits when they are preserved on a system that has them, otherwise the configured mode.</summary>
    private static int FileModeOf(FileInfo file, SshScpOptions options) =>
        options.Preserve && !OperatingSystem.IsWindows() ? (int)file.UnixFileMode & 0x1FF : (int)options.FileMode;

    /// <summary>
    /// The name to send for a stream upload: the last component of the remote path. Besides <c>/</c>, a Windows path (double-quoted)
    /// also ends components at <c>\</c> and a drive's <c>:</c>, and a device path (unquoted) at its file system's <c>:</c>, as in
    /// <c>flash:backup.cfg</c>; scp refuses a name that still holds a separator.
    /// </summary>
    private static string RemoteFileName(string remotePath, SshScpPathQuoting quoting) =>
        LastComponent(remotePath, quoting) is { Length: > 0 } name ? name : throw new ArgumentException("The remote path must name a file.", nameof(remotePath));

    /// <summary>The last component of a remote path, without trailing separators, as scp names it; empty when there is none (<c>/</c>).</summary>
    private static string LastComponent(string remotePath, SshScpPathQuoting quoting)
    {
        char[] separators = quoting switch
        {
            SshScpPathQuoting.DoubleQuote => ['/', '\\', ':'],
            SshScpPathQuoting.None => ['/', ':'],
            _ => ['/'],
        };
        var name = remotePath.TrimEnd(separators);
        return name[(name.LastIndexOfAny(separators) + 1)..];
    }
}
