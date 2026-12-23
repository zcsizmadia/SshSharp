using System.Runtime.InteropServices;

namespace SshSharp.Sftp;

/// <summary>
/// Whether a local path is a regular file. .NET has no public API for the file type on Unix, and opening a FIFO blocks until a writer
/// comes (with no way to cancel), so a directory upload asks the runtime's own native shim (<c>SystemNative_LStat</c> in
/// libSystem.Native, part of every .NET runtime on Unix), whose file-status layout and type bits are the same on every platform.
/// </summary>
internal static class LocalFileType
{
    private const int TypeMask = 0xF000; // S_IFMT
    private const int Fifo = 0x1000; // S_IFIFO
    private const int CharacterDevice = 0x2000; // S_IFCHR
    private const int BlockDevice = 0x6000; // S_IFBLK
    private const int Socket = 0xC000; // S_IFSOCK

    private static int s_unavailable;

    /// <summary>False only for a FIFO, socket or device file; true otherwise, and whenever the type cannot be told (Windows has no FIFOs or device files in a directory tree).</summary>
    /// <param name="path">The path.</param>
    /// <param name="followLinks">Whether a symbolic link is judged by its target (stat) rather than as itself (lstat): a single file
    /// opened by its path is reached through a link, while a directory walk sees the link as an entry.</param>
    public static bool IsRegularFile(string path, bool followLinks = false)
    {
        if (OperatingSystem.IsWindows() || Volatile.Read(ref s_unavailable) != 0)
        {
            return true;
        }

        try
        {
            // struct FileStatus { int32 Flags; int32 Mode; ... }: a generous buffer, since only Mode is read.
            var status = new byte[256];
            if ((followLinks ? Stat(path, status) : LStat(path, status)) != 0)
            {
                return true; // gone or unreadable: the upload reports the real error when it opens the file
            }

            // Only the four special types are skipped; anything else counts as a regular file. Should the runtime's layout ever
            // change, a misread mode then uploads a file it might have skipped, rather than silently skipping ordinary files.
            return (MemoryMarshal.Read<int>(status.AsSpan(4)) & TypeMask) is not (Fifo or CharacterDevice or BlockDevice or Socket);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            Volatile.Write(ref s_unavailable, 1);
            return true;
        }
    }

    [DllImport("libSystem.Native", EntryPoint = "SystemNative_LStat")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int LStat(byte[] utf8PathWithNul, [Out] byte[] status);

    [DllImport("libSystem.Native", EntryPoint = "SystemNative_Stat")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static extern int Stat(byte[] utf8PathWithNul, [Out] byte[] status);

    private static int LStat(string path, byte[] status) => LStat([.. System.Text.Encoding.UTF8.GetBytes(path), 0], status);

    private static int Stat(string path, byte[] status) => Stat([.. System.Text.Encoding.UTF8.GetBytes(path), 0], status);

    /// <summary>
    /// Throws when <paramref name="path"/> (or what a link there leads to) is a FIFO, socket or device file, as scp and sftp refuse one: a
    /// FIFO's open blocks until a writer comes, which no cancellation reaches, and its size says nothing of what it will give.
    /// </summary>
    public static void ThrowUnlessRegularFile(string path)
    {
        if (!IsRegularFile(path, followLinks: true))
        {
            throw new IOException($"'{path}' is not a regular file.");
        }
    }
}
