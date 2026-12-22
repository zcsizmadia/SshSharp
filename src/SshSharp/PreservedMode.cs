using Microsoft.Win32.SafeHandles;

namespace SshSharp;

/// <summary>
/// The permissions a download with <c>Preserve</c> gives local files and directories. The exact ones are set once the contents are in (they
/// may not allow writing). Until then, and for good after a failure, nobody gets more than those allow, except the owner, who writes: a file
/// that is private on the server is never readable by others here. Null permissions (none to preserve) mean this system's defaults.
/// </summary>
internal static class PreservedMode
{
    /// <summary>The bits preserved: read, write and execute for owner, group and others, never set-id or sticky.</summary>
    internal const UnixFileMode Bits = (UnixFileMode)0x1FF; // 0777

    private const UnixFileMode OwnerFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode OwnerDirectory = OwnerFile | UnixFileMode.UserExecute;

    /// <summary>What a file has while it is written: the permissions to preserve, and the owner's to read and write.</summary>
    public static UnixFileMode? WhileWriting(UnixFileMode? permissions) => (permissions & Bits) | OwnerFile;

    /// <summary>What a directory has while it is filled: the permissions to preserve, and all of the owner's.</summary>
    public static UnixFileMode? WhileFilling(UnixFileMode? permissions) => (permissions & Bits) | OwnerDirectory;

    /// <summary>Opens a local file to write; one it creates has <see cref="WhileWriting"/>. Follow with <see cref="Restrict"/>.</summary>
    public static FileStream OpenWrite(string path, FileMode mode, int bufferSize, UnixFileMode? permissions)
    {
        var options = new FileStreamOptions
        {
            Mode = mode,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = bufferSize,
            Options = FileOptions.Asynchronous,
        };
        if (!OperatingSystem.IsWindows() && WhileWriting(permissions) is { } initial)
        {
            options.UnixCreateMode = initial;
        }

        return new FileStream(path, options);
    }

    /// <summary>Takes from a file that was there already what <see cref="WhileWriting"/> does not allow, before anything is written to it.</summary>
    public static void Restrict(SafeFileHandle file, UnixFileMode? permissions)
    {
        if (!OperatingSystem.IsWindows() && WhileWriting(permissions) is { } allowed && File.GetUnixFileMode(file) is var current
            && (current & Bits & ~allowed) is var excess and not UnixFileMode.None)
        {
            File.SetUnixFileMode(file, current & ~excess);
        }
    }

    /// <summary>Creates a local directory with <see cref="WhileFilling"/>, or takes from one that is there what that does not allow.</summary>
    public static void CreateDirectory(string path, UnixFileMode? permissions)
    {
        if (OperatingSystem.IsWindows() || WhileFilling(permissions) is not { } allowed)
        {
            Directory.CreateDirectory(path);
            return;
        }

        Directory.CreateDirectory(path, allowed);
        var current = File.GetUnixFileMode(path);
        if ((current & Bits & ~allowed) is var excess and not UnixFileMode.None)
        {
            File.SetUnixFileMode(path, current & ~excess);
        }
    }
}
