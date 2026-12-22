using System.Text;

namespace SshSharp.Config;

/// <summary>The result of checking a presented host key against a <see cref="KnownHostsFile"/>.</summary>
public enum KnownHostsCheckResult
{
    /// <summary>No entry for this host and key type.</summary>
    Unknown,

    /// <summary>An entry for this host has exactly this key.</summary>
    Match,

    /// <summary>The host has an entry of the same key type with a different key (possible attack).</summary>
    Changed,

    /// <summary>The key is listed with <c>@revoked</c> for this host.</summary>
    Revoked,
}

/// <summary>
/// An OpenSSH <c>known_hosts</c> file. Comments, blank lines and unrecognized lines are preserved when the file is saved.
/// </summary>
public sealed class KnownHostsFile
{
    private readonly List<Line> _lines = [];

    /// <summary>Creates an empty file.</summary>
    public KnownHostsFile()
    {
    }

    /// <summary>The valid entries, in file order.</summary>
    public IReadOnlyList<KnownHostsEntry> Entries => [.. _lines.Where(l => l.Entry is not null).Select(l => l.Entry!)];

    /// <summary>The number of lines that could not be parsed (kept as-is).</summary>
    public int InvalidLineCount => _lines.Count(l => l.Entry is null && l.IsInvalid);

    /// <summary>Parses <c>known_hosts</c> text.</summary>
    public static KnownHostsFile Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var file = new KnownHostsFile();
        var content = text.Length > 0 && text[^1] == '\n' ? text[..^1] : text;
        if (text.Length == 0)
        {
            return file;
        }

        foreach (var raw in content.Split('\n'))
        {
            file._lines.Add(ParseLine(raw.TrimEnd('\r')));
        }

        return file;
    }

    /// <summary>Loads a file. A missing file gives an empty <see cref="KnownHostsFile"/>.</summary>
    public static async Task<KnownHostsFile> LoadAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!File.Exists(path))
        {
            return new KnownHostsFile();
        }

        // Shared, because ssh (or another connection) may be appending a key at this moment.
        await using var stream = OpenShared(path, useAsync: true);
        using var reader = new StreamReader(stream);
        return Parse(await reader.ReadToEndAsync(cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Loads a file. A missing file gives an empty <see cref="KnownHostsFile"/>.</summary>
    public static KnownHostsFile Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!File.Exists(path))
        {
            return new KnownHostsFile();
        }

        // Stryker disable once Boolean : a handle opened for asynchronous I/O reads the same bytes synchronously
        using var stream = OpenShared(path, useAsync: false);
        using var reader = new StreamReader(stream);
        return Parse(reader.ReadToEnd());
    }

    private static FileStream OpenShared(string path, bool useAsync) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, useAsync);

    /// <summary>Finds the entries that apply to a host and port.</summary>
    public IEnumerable<KnownHostsEntry> Find(string host, int port = 22) =>
        _lines.Where(l => l.Entry is not null && l.Entry.Matches(host, port)).Select(l => l.Entry!);

    /// <summary>Finds <c>@cert-authority</c> keys that apply to a host and port.</summary>
    public IEnumerable<KnownHostsEntry> FindCertificateAuthorities(string host, int port = 22) =>
        Find(host, port).Where(e => e.Marker == KnownHostsMarker.CertAuthority);

    /// <summary>Checks a presented host key on port 22, as <see cref="Check(string, int, string, ReadOnlySpan{byte})"/> does.</summary>
    public KnownHostsCheckResult Check(string host, string keyType, ReadOnlySpan<byte> publicKey) => Check(host, 22, keyType, publicKey);

    /// <summary>Checks a presented host key. <c>@revoked</c> wins over everything; a matching key wins over a changed one.</summary>
    public KnownHostsCheckResult Check(string host, int port, string keyType, ReadOnlySpan<byte> publicKey)
    {
        var matched = false;
        var changed = false;
        foreach (var entry in Find(host, port))
        {
            if (entry.Marker == KnownHostsMarker.CertAuthority)
            {
                continue;
            }

            var sameKey = entry.KeyType == keyType && entry.PublicKey.Span.SequenceEqual(publicKey);
            if (entry.Marker == KnownHostsMarker.Revoked)
            {
                if (sameKey)
                {
                    return KnownHostsCheckResult.Revoked;
                }
            }
            else if (sameKey)
            {
                matched = true;
            }
            else if (entry.KeyType == keyType)
            {
                changed = true;
            }
        }

        return matched ? KnownHostsCheckResult.Match : changed ? KnownHostsCheckResult.Changed : KnownHostsCheckResult.Unknown;
    }

    /// <summary>Checks a presented host key on port 22, as <see cref="Check(string, int, SshPublicKey)"/> does.</summary>
    public KnownHostsCheckResult Check(string host, SshPublicKey key) => Check(host, 22, key);

    /// <summary>Checks a presented host key, as <see cref="Check(string, int, string, ReadOnlySpan{byte})"/> does with its type and blob.</summary>
    public KnownHostsCheckResult Check(string host, int port, SshPublicKey key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Check(host, port, key.KeyType, key.Blob.Span);
    }

    /// <summary>
    /// Appends an entry for a host's key, as <see cref="Add(string, int, string, ReadOnlySpan{byte}, bool, string?, KnownHostsMarker)"/>
    /// does with its type and blob. The key's own <see cref="SshPublicKey.Comment"/> is not written; pass <paramref name="comment"/> for one.
    /// </summary>
    /// <param name="host">The host name or address.</param>
    /// <param name="port">The port.</param>
    /// <param name="key">The host's key.</param>
    /// <param name="hash">Whether to store the host hashed (<c>HashKnownHosts</c>).</param>
    /// <param name="comment">An optional comment.</param>
    /// <param name="marker">An optional marker.</param>
    public KnownHostsEntry Add(string host, int port, SshPublicKey key, bool hash = false, string? comment = null,
        KnownHostsMarker marker = KnownHostsMarker.None)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Add(host, port, key.KeyType, key.Blob.Span, hash, comment, marker);
    }

    /// <summary>Appends an entry for a host.</summary>
    /// <param name="host">The host name or address.</param>
    /// <param name="port">The port.</param>
    /// <param name="keyType">The key type, for example <c>ssh-ed25519</c>.</param>
    /// <param name="publicKey">The public key blob.</param>
    /// <param name="hash">Whether to store the host hashed (<c>HashKnownHosts</c>).</param>
    /// <param name="comment">An optional comment.</param>
    /// <param name="marker">An optional marker.</param>
    public KnownHostsEntry Add(string host, int port, string keyType, ReadOnlySpan<byte> publicKey, bool hash = false,
        string? comment = null, KnownHostsMarker marker = KnownHostsMarker.None)
    {
        var entry = KnownHostsEntry.ForHost(host, port, keyType, publicKey.ToArray(), hash, comment, marker);
        // Stryker disable once Boolean : IsInvalid counts only for a line without an entry
        _lines.Add(new Line(entry.ToLine(), entry, false));
        return entry;
    }

    /// <summary>
    /// Removes a host, like <c>ssh-keygen -R</c>: a line that names only this host (or its hash) is dropped, and on a line with several
    /// host patterns only this host's pattern is removed. Lines that match only through a wildcard are kept, because they also cover
    /// other hosts, and <c>@cert-authority</c>/<c>@revoked</c> lines are never touched. Returns the number of entries changed or removed.
    /// </summary>
    public int Remove(string host, int port = 22) => Remove(host, port, _ => true);

    /// <summary>Like <see cref="Remove(string, int)"/>, limited to the entries <paramref name="which"/> selects (by key, for example).</summary>
    internal int Remove(string host, int port, Func<KnownHostsEntry, bool> which)
    {
        var name = KnownHostsEntry.FormatHost(host, port);
        var count = 0;
        for (var i = _lines.Count - 1; i >= 0; i--)
        {
            var entry = _lines[i].Entry;
            if (entry is null || entry.Marker != KnownHostsMarker.None || !entry.Matches(host, port) || !which(entry))
            {
                continue;
            }

            if (entry.IsHashed)
            {
                count++;
                _lines.RemoveAt(i);
                // Stryker disable once Statement : a hashed entry's one pattern is never the plain name, so the code below would continue too
                continue;
            }

            var patterns = entry.HostPatterns.Split(',');
            var remaining = patterns.Where(p => !p.Equals(name, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (remaining.Length == patterns.Length)
            {
                continue; // matched only by a wildcard: the line is about other hosts too
            }

            count++;
            if (remaining.Length == 0)
            {
                _lines.RemoveAt(i);
            }
            else
            {
                var updated = entry.WithHostPatterns(string.Join(',', remaining));
                // Stryker disable once Boolean : IsInvalid counts only for a line without an entry
                _lines[i] = new Line(updated.ToLine(), updated, false);
            }
        }

        return count;
    }

    /// <summary>Formats the file as text, with <c>\n</c> line endings.</summary>
    public override string ToString()
    {
        var sb = new StringBuilder();
        foreach (var line in _lines)
        {
            sb.Append(line.Raw).Append('\n');
        }

        return sb.ToString();
    }

    /// <summary>
    /// Saves the file, replacing it atomically and creating the directory if needed (0700 on Unix, as ssh creates ~/.ssh). The file is
    /// written private (0600 on Unix) and then gets the mode of the one it replaces. A symbolic link at <paramref name="path"/> stays in
    /// place: the file it leads to is replaced.
    /// </summary>
    public async Task SaveAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var target = Target(path);
        var temp = PrepareTemp(target);
        try
        {
            var stream = CreateTemp(temp);
            await using (stream.ConfigureAwait(false))
            {
                var writer = new StreamWriter(stream);
                await using (writer.ConfigureAwait(false))
                {
                    await writer.WriteAsync(ToString().AsMemory(), cancellationToken).ConfigureAwait(false);
                }
            }

            KeepMode(target, temp);
            for (var attempt = 1; !TryReplace(temp, target, attempt); attempt++)
            {
                await Task.Delay(ReplaceRetryDelay * attempt, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            File.Delete(temp);
        }
    }

    private const int ReplaceAttempts = 8;

    private static readonly TimeSpan ReplaceRetryDelay = TimeSpan.FromMilliseconds(25);

    /// <summary>
    /// Replaces <paramref name="path"/> with <paramref name="temp"/>. On Windows the replace fails while another process has the file open
    /// (ssh reading it, an editor, a backup tool): a sharing violation that passes, so it is retried a few times before giving up.
    /// </summary>
    private static bool TryReplace(string temp, string path, int attempt)
    {
        try
        {
            File.Move(temp, path, overwrite: true);
            return true;
        }
        // Stryker disable once Equality : one retry more shows only in how long a failure takes; the tests see the retries and the failure
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && attempt < ReplaceAttempts)
        {
            return false;
        }
    }

    /// <summary>
    /// The file a save replaces: where a symbolic link at <paramref name="path"/> finally leads, so that the link stays a link (one into a
    /// dotfiles repository, say) and the file it points to is rewritten.
    /// </summary>
    private static string Target(string path)
    {
        var full = Path.GetFullPath(path);
        return new FileInfo(full).LinkTarget is null ? full : File.ResolveLinkTarget(full, returnFinalTarget: true)?.FullName ?? full;
    }

    /// <summary>
    /// Creates the temporary file private from the start (0600 on Unix), so that a known_hosts file kept private is never readable by
    /// others while it is written; <see cref="KeepMode"/> then gives it the mode of the file it replaces.
    /// </summary>
    private static FileStream CreateTemp(string temp)
    {
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(temp, options);
    }

    /// <summary>The rewritten file keeps the permissions of the one it replaces (a 0600 known_hosts stays 0600).</summary>
    private static void KeepMode(string path, string temp)
    {
        if (!OperatingSystem.IsWindows() && File.Exists(path))
        {
            File.SetUnixFileMode(temp, File.GetUnixFileMode(path));
        }
    }

    /// <summary>
    /// Saves the file, replacing it atomically and creating the directory if needed, as <see cref="SaveAsync(string, CancellationToken)"/>
    /// does.
    /// </summary>
    public void Save(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var target = Target(path);
        var temp = PrepareTemp(target);
        try
        {
            using (var writer = new StreamWriter(CreateTemp(temp)))
            {
                writer.Write(ToString());
            }

            KeepMode(target, temp);
            for (var attempt = 1; !TryReplace(temp, target, attempt); attempt++)
            {
                // Stryker disable once Arithmetic : the back-off shows only in timing
                Thread.Sleep(ReplaceRetryDelay * attempt);
            }
        }
        finally
        {
            File.Delete(temp);
        }
    }

    /// <summary>
    /// Appends one entry to a file without rewriting it (creating the file and directory if needed), the way <c>ssh</c> records a
    /// new host key. Other processes appending at the same time do not lose their lines, unlike a load-modify-save.
    /// </summary>
    /// <returns>The entry that was written.</returns>
    public static Task<KnownHostsEntry> AppendAsync(string path, string host, int port, string keyType, ReadOnlyMemory<byte> publicKey,
        bool hash = false, CancellationToken cancellationToken = default) =>
        AppendAsync(path, host, port, keyType, publicKey, hash, comment: null, KnownHostsMarker.None, cancellationToken);

    /// <summary>
    /// Appends one entry to a file without rewriting it, as <see cref="AppendAsync(string, string, int, string, ReadOnlyMemory{byte}, bool, CancellationToken)"/>
    /// does, with a comment and a marker, as <see cref="Add(string, int, string, ReadOnlySpan{byte}, bool, string?, KnownHostsMarker)"/> takes them.
    /// </summary>
    /// <param name="path">The known_hosts file.</param>
    /// <param name="host">The host name or address.</param>
    /// <param name="port">The port.</param>
    /// <param name="keyType">The key type, for example <c>ssh-ed25519</c>.</param>
    /// <param name="publicKey">The public key blob.</param>
    /// <param name="hash">Whether to store the host hashed (<c>HashKnownHosts</c>).</param>
    /// <param name="comment">A comment for the line, or null.</param>
    /// <param name="marker">A marker (<c>@cert-authority</c>, <c>@revoked</c>), or none.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <returns>The entry that was written.</returns>
    public static async Task<KnownHostsEntry> AppendAsync(string path, string host, int port, string keyType, ReadOnlyMemory<byte> publicKey,
        bool hash, string? comment, KnownHostsMarker marker = KnownHostsMarker.None, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var entry = KnownHostsEntry.ForHost(host, port, keyType, publicKey.ToArray(), hash, comment, marker);
        return await AppendAsync(path, entry, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Appends one entry for a host's key to a file without rewriting it, as
    /// <see cref="AppendAsync(string, string, int, string, ReadOnlyMemory{byte}, bool, string?, KnownHostsMarker, CancellationToken)"/> does
    /// with the key's type and blob. The key's own <see cref="SshPublicKey.Comment"/> is not written; pass <paramref name="comment"/> for one.
    /// </summary>
    /// <param name="path">The known_hosts file.</param>
    /// <param name="host">The host name or address.</param>
    /// <param name="port">The port.</param>
    /// <param name="key">The host's key.</param>
    /// <param name="hash">Whether to store the host hashed (<c>HashKnownHosts</c>).</param>
    /// <param name="comment">A comment for the line, or null.</param>
    /// <param name="marker">A marker (<c>@cert-authority</c>, <c>@revoked</c>), or none.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <returns>The entry that was written.</returns>
    public static Task<KnownHostsEntry> AppendAsync(string path, string host, int port, SshPublicKey key, bool hash = false, string? comment = null,
        KnownHostsMarker marker = KnownHostsMarker.None, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(key);
        return AppendAsync(path, KnownHostsEntry.ForHost(host, port, key.KeyType, key.Blob, hash, comment, marker), cancellationToken);
    }

    private static async Task<KnownHostsEntry> AppendAsync(string path, KnownHostsEntry entry, CancellationToken cancellationToken)
    {
        CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);

        // Start on a new line if the file does not end with one (a hand-edited file).
        var prefix = File.Exists(path) && EndsWithoutNewline(path) ? "\n" : string.Empty;
        await File.AppendAllTextAsync(path, prefix + entry.ToLine() + "\n", cancellationToken).ConfigureAwait(false);
        return entry;
    }

    private static bool EndsWithoutNewline(string path)
    {
        // Stryker disable once Bitwise : only Windows enforces sharing modes, and the tests cannot hold a file open from another process there
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (stream.Length == 0)
        {
            return false;
        }

        stream.Seek(-1, SeekOrigin.End);
        return stream.ReadByte() != '\n';
    }

    private static string PrepareTemp(string path)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path))!;
        CreateDirectory(directory);
        return Path.Join(directory, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
    }

    /// <summary>
    /// Creates a missing directory for the file private (0700 on Unix), as ssh creates ~/.ssh, so that other users cannot list it or
    /// read what is put there later. An existing directory is left as it is.
    /// </summary>
    private static void CreateDirectory(string directory)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory);
        }
        else if (!Directory.Exists(directory))
        {
            Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }

    private static Line ParseLine(string raw)
    {
        var span = raw.AsSpan().Trim();
        if (span.IsEmpty || span[0] == '#')
        {
            return new Line(raw, null, false);
        }

        var fields = new List<string>(4);
        while (!span.IsEmpty && fields.Count < 4)
        {
            var end = span.IndexOfAny(' ', '\t');
            if (end < 0)
            {
                fields.Add(span.ToString());
                span = default;
                break;
            }

            fields.Add(span[..end].ToString());
            span = span[end..].TrimStart(" \t");
            if (fields.Count == 3)
            {
                break;
            }
        }

        var comment = span.IsEmpty ? null : span.ToString();
        var marker = KnownHostsMarker.None;
        if (fields.Count > 0 && fields[0].StartsWith('@'))
        {
            marker = fields[0] switch
            {
                "@cert-authority" => KnownHostsMarker.CertAuthority,
                "@revoked" => KnownHostsMarker.Revoked,
                _ => (KnownHostsMarker)(-1),
            };
            // Stryker disable once Equality : the known markers are positive, so <= 0 finds only the unknown one too
            if (marker < 0)
            {
                return new Line(raw, null, true);
            }

            // At most three fields were read, so with the marker removed the key is never among them.
            fields.RemoveAt(0);
            if (comment is not null)
            {
                // The comment was split off before the marker shifted the fields. It was trimmed, so it does not start with a separator
                // and end is never 0.
                var rest = comment.AsSpan();
                var end = rest.IndexOfAny(' ', '\t');
                // Stryker disable once Equality : end is never 0 (above)
                fields.Add(end < 0 ? rest.ToString() : rest[..end].ToString());
                // Stryker disable once Equality : end is never 0 (above)
                comment = end < 0 ? null : rest[end..].TrimStart(" \t").ToString();
                if (string.IsNullOrEmpty(comment))
                {
                    comment = null;
                }
            }
        }

        // A field of only non-separator whitespace (a vertical tab, say) is as malformed as a missing one: keep the line, ignore it.
        if (fields.Count < 3 || string.IsNullOrWhiteSpace(fields[0]) || string.IsNullOrWhiteSpace(fields[1]) || !TryDecode(fields[2], out var key))
        {
            return new Line(raw, null, true);
        }

        return new Line(raw, KnownHostsEntry.FromParsedFields(fields[0], fields[1], key, marker, comment), false);
    }

    private static bool TryDecode(string base64, out byte[] key)
    {
        try
        {
            key = Convert.FromBase64String(base64);
            return key.Length > 0;
        }
        catch (FormatException)
        {
            key = [];
            return false;
        }
    }

    private readonly record struct Line(string Raw, KnownHostsEntry? Entry, bool IsInvalid);
}