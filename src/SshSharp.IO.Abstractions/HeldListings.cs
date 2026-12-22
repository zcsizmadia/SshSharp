using SshSharp.Sftp;

namespace SshSharp.IO.Abstractions;

/// <summary>
/// The listings a recursive search or delete holds: one for each directory it is inside. The server chooses how deep the tree is and what
/// the directories list, so both the depth and the memory they take together are limited. Only names and attributes are kept: each path
/// repeats its directory's, and is joined again when needed.
/// </summary>
internal sealed class HeldListings(SftpFileSystem fileSystem)
{
    /// <summary>The most levels below the directory searched or deleted: as many as a recursive listing can be asked for (<see cref="SftpListOptions.MaxDepth"/>).</summary>
    internal const int MaxDepth = 1024;

    // What an entry and an extended attribute take besides their text and data, roughly.
    private const int EntryOverhead = 256;
    private const int ExtendedOverhead = 128;

    private long _held;

    public readonly record struct Item(string Name, SftpFileAttributes Attributes);

    /// <summary>The entries of the directory <paramref name="full"/>, <paramref name="depth"/> levels down; released with <see cref="Release"/>.</summary>
    /// <exception cref="IOException">The tree is too deep, or the listings held take too much memory.</exception>
    public List<Item> Read(string full, int depth)
    {
        if (depth > MaxDepth)
        {
            throw new IOException($"The remote tree is deeper than {MaxDepth} levels.");
        }

        var items = fileSystem.Run(full, true, async (sftp, ct) =>
        {
            var list = new List<Item>();
            await foreach (var entry in sftp.ListDirectoryAsync(full, ct).ConfigureAwait(false))
            {
                list.Add(new Item(entry.Name, entry.Attributes));
            }

            return list;
        }, retry: true);
        _held += Cost(items);
        return _held <= fileSystem.MaxListingBytes
            ? items
            : throw new IOException($"The remote tree is too large: the listings held at once take more than {fileSystem.MaxListingBytes} bytes.");
    }

    /// <summary>Gives back what a listing took, once it is no longer needed.</summary>
    public void Release(List<Item> items) => _held -= Cost(items);

    private static long Cost(List<Item> items)
    {
        var total = 0L;
        foreach (var (name, attributes) in items)
        {
            total += EntryOverhead + (sizeof(char) * (long)name.Length);
            foreach (var (key, data) in attributes.Extended)
            {
                total += ExtendedOverhead + (sizeof(char) * (long)key.Length) + data.Length;
            }
        }

        return total;
    }
}
