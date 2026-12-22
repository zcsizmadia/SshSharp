namespace SshSharp.Sftp;

/// <summary>
/// The memory the entries of directory listings may still take: of one listing, or of all those a directory transfer, a recursive listing
/// or a recursive delete holds at once. The server chooses the names, and each entry repeats its directory's path, so a limit on the
/// number of entries alone would let a few megabytes sent become many gigabytes held. Safe to use from several listings at once.
/// </summary>
internal sealed class ListingBudget(long limit)
{
    /// <summary>What an entry takes besides its text, roughly: the record, its attributes, three strings and a place in a list.</summary>
    internal const int EntryOverhead = 256;

    /// <summary>What an extended attribute takes besides its name and data, roughly.</summary>
    internal const int ExtendedOverhead = 128;

    private long _held;

    /// <summary>Counts an entry of the listing of <paramref name="path"/>, or fails when it is more than the limit allows.</summary>
    public void Add(SftpFileInfo entry, string path)
    {
        if (Interlocked.Add(ref _held, Cost(entry)) > limit)
        {
            throw new SshException(SshFailureReason.ProtocolError,
                $"The SFTP server's listing of '{ServerText.Clean(path)}' is too large: the names and paths of the listings held at once take more than {limit} bytes.");
        }
    }

    /// <summary>Gives back what the entries of a listing took, once it is no longer held.</summary>
    public void Release(List<SftpFileInfo> entries)
    {
        var total = 0L;
        foreach (var entry in entries)
        {
            total += Cost(entry);
        }

        Interlocked.Add(ref _held, -total);
    }

    private static long Cost(SftpFileInfo entry)
    {
        var cost = EntryOverhead + (sizeof(char) * ((long)entry.Name.Length + entry.FullPath.Length + entry.LongName.Length));
        foreach (var (name, data) in entry.Attributes.Extended)
        {
            cost += ExtendedOverhead + (sizeof(char) * (long)name.Length) + data.Length;
        }

        return cost;
    }
}
