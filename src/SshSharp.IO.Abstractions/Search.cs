using SshSharp.Sftp;

namespace SshSharp.IO.Abstractions;

/// <summary>Directory enumeration as <c>Directory.Enumerate*</c> does it: wildcards, recursion and <see cref="EnumerationOptions"/>.</summary>
internal static class Search
{
    public enum Kind
    {
        Files,
        Directories,
        Both,
    }

    /// <summary>
    /// An entry found: the path to return (the given path joined with names), the server path, its own attributes (a link's are the
    /// link's), what a link points to (null for other entries, and for a link that leads nowhere), and whether it is a directory.
    /// </summary>
    public readonly record struct Entry(string Path, string FullPath, string Name, SftpFileAttributes Attributes, SftpFileAttributes? Target, bool IsDirectory);

    /// <summary>
    /// The options the <see cref="SearchOption"/> overloads use: recursion as asked, nothing skipped, and inaccessible directories an
    /// error. (The <see cref="EnumerationOptions"/> overloads default to skipping hidden and system entries and ignoring inaccessible
    /// directories, as .NET's do.)
    /// </summary>
    public static EnumerationOptions Legacy(SearchOption searchOption) => new()
    {
        RecurseSubdirectories = searchOption == SearchOption.AllDirectories,
        IgnoreInaccessible = false,
        AttributesToSkip = 0,
        MatchType = MatchType.Win32,
    };

    /// <summary>The matching entries; a missing directory fails here, before the first entry.</summary>
    public static IEnumerable<Entry> Entries(SftpFileSystem fileSystem, string path, string searchPattern, EnumerationOptions options, Kind kind)
    {
        ArgumentNullException.ThrowIfNull(searchPattern);
        ArgumentNullException.ThrowIfNull(options);
        var full = fileSystem.Full(path);
        if (fileSystem.Stat(full) is not { IsDirectory: true })
        {
            throw new DirectoryNotFoundException($"Could not find a part of the path '{path}'.");
        }

        return Walk(fileSystem, path, full, searchPattern, options, kind);
    }

    private static IEnumerable<Entry> Walk(SftpFileSystem fileSystem, string display, string full, string pattern, EnumerationOptions options, Kind kind)
    {
        // A loop over the directories it is inside, not nested iterators: the server decides how deep the tree is, and each level of
        // nesting takes stack for every entry passed up through it (a secondary thread's stack is 512 KiB on macOS).
        var held = new HeldListings(fileSystem);
        var levels = new Stack<SearchLevel>();
        (string Display, string Full)? enter = (display, full);
        while (true)
        {
            if (enter is var (enterDisplay, enterFull))
            {
                enter = null;
                if (Read(held, enterFull, levels.Count, options) is { } listing)
                {
                    if (options.ReturnSpecialDirectories && kind != Kind.Files)
                    {
                        foreach (var special in new[] { ".", ".." })
                        {
                            if (Matches(special, pattern, options))
                            {
                                yield return new Entry(RemotePath.Join(enterDisplay, special), RemotePath.Join(enterFull, special), special, new SftpFileAttributes { FileType = SftpFileType.Directory }, null, true);
                            }
                        }
                    }

                    levels.Push(new SearchLevel(enterDisplay, enterFull, listing));
                }
            }

            if (!levels.TryPeek(out var level))
            {
                yield break;
            }

            if (level.Next == level.Items.Length)
            {
                levels.Pop();
                held.Release(level.Listing);
                continue;
            }

            var item = level.Items[level.Next++];
            var attributes = item.Attributes;
            var childFull = RemotePath.Join(level.Full, item.Name);
            var target = attributes.IsSymbolicLink ? fileSystem.Stat(childFull) : null;
            var isDirectory = attributes.IsDirectory || target is { IsDirectory: true };
            if ((Attributes.From(attributes, item.Name, target) & options.AttributesToSkip) != 0)
            {
                continue; // skipped entirely, as .NET does: a hidden directory is not searched either
            }

            var childDisplay = RemotePath.Join(level.Display, item.Name);
            var wanted = kind == Kind.Both || (kind == Kind.Directories) == isDirectory;
            if (wanted && Matches(item.Name, pattern, options))
            {
                yield return new Entry(childDisplay, childFull, item.Name, attributes, target, isDirectory);
            }

            // Links to directories are listed but not followed, so a link cannot loop the search. The directory is entered next, so
            // its entries come right after it, as they would from recursion.
            var depth = levels.Count - 1;
            if (options.RecurseSubdirectories && attributes.IsDirectory && depth < options.MaxRecursionDepth)
            {
                enter = (childDisplay, childFull);
            }
        }
    }

    /// <summary>A directory's listing, or null for an inaccessible one below the top when <see cref="EnumerationOptions.IgnoreInaccessible"/> is set.</summary>
    private static List<HeldListings.Item>? Read(HeldListings held, string full, int depth, EnumerationOptions options)
    {
        try
        {
            return held.Read(full, depth);
        }
        catch (UnauthorizedAccessException) when (options.IgnoreInaccessible && depth > 0)
        {
            return null;
        }
    }

    /// <summary>A directory being searched: its entries in name order, and how many of them are done.</summary>
    private sealed class SearchLevel(string display, string full, List<HeldListings.Item> listing)
    {
        public string Display { get; } = display;

        public string Full { get; } = full;

        /// <summary>The listing as read, to release what it took.</summary>
        public List<HeldListings.Item> Listing { get; } = listing;

        public HeldListings.Item[] Items { get; } = [.. listing.OrderBy(e => e.Name, StringComparer.Ordinal)];

        public int Next { get; set; }
    }

    /// <summary>
    /// Whether a name matches a search pattern: <c>*</c> any run of characters, <c>?</c> one character, and <c>*.*</c> everything, as
    /// .NET's Win32 matching treats it. Case-sensitive (the server's file names are) unless <see cref="MatchCasing.CaseInsensitive"/>.
    /// </summary>
    public static bool Matches(string name, string pattern, EnumerationOptions options)
    {
        if (pattern is "*" or "" || (pattern == "*.*" && options.MatchType == MatchType.Win32))
        {
            return true;
        }

        var ignoreCase = options.MatchCasing == MatchCasing.CaseInsensitive;
        return Wildcard(name.AsSpan(), pattern.AsSpan(), ignoreCase);
    }

    private static bool Wildcard(ReadOnlySpan<char> name, ReadOnlySpan<char> pattern, bool ignoreCase)
    {
        // Iterative matching with backtracking to the last '*': linear in practice, no recursion on hostile patterns.
        int n = 0, p = 0, star = -1, mark = 0;
        while (n < name.Length)
        {
            if (p < pattern.Length && (pattern[p] == '?' || Same(pattern[p], name[n], ignoreCase)))
            {
                n++;
                p++;
            }
            else if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                mark = n;
            }
            else if (star >= 0)
            {
                p = star + 1;
                n = ++mark;
            }
            else
            {
                return false;
            }
        }

        while (p < pattern.Length && pattern[p] == '*')
        {
            p++;
        }

        return p == pattern.Length;
    }

    private static bool Same(char a, char b, bool ignoreCase) => a == b || (ignoreCase && char.ToUpperInvariant(a) == char.ToUpperInvariant(b));
}
