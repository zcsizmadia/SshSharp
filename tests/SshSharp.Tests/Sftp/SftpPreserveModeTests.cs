using System.Collections.Concurrent;
using SshSharp.Sftp;
using SshSharp.Tests.Protocol;

namespace SshSharp.Tests.Sftp;

/// <summary>
/// With <see cref="SftpTransferOptions.Preserve"/>, a private file is private from the start, not only once its contents are in: others on
/// the receiving machine could read it meanwhile, and for good after a transfer that failed.
/// </summary>
public sealed class SftpPreserveModeTests : IDisposable
{
    private const string Home = FakeSftpServer.Home;
    private const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode PrivateDirectory = Private | UnixFileMode.UserExecute;
    private const UnixFileMode Public = Private | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode PublicDirectory = (UnixFileMode)0x1ED; // 0755
    private const UnixFileMode Others = (UnixFileMode)0x3F; // 0077

    private readonly string _dir = Directory.CreateTempSubdirectory("sshsharp-preserve-mode-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static CancellationToken Timeout() => new CancellationTokenSource(TimeSpan.FromSeconds(60)).Token;

    /// <summary>A local path's mode, for callbacks: the analyzer does not see there that the test returned on Windows.</summary>
    private static UnixFileMode ModeOf(string path) => OperatingSystem.IsWindows() ? UnixFileMode.None : File.GetUnixFileMode(path);

    private static async Task RunAsync(FakeSftpServer files, Func<SftpClient, Task> test)
    {
        await using var ssh = new FakeSessionServer();
        files.Install(ssh);
        _ = ssh.StartAsync();
        await using var client = await SshClient.ConnectAsync(ssh.ClientStream, new SshClientOptions
        {
            UserName = "tester",
            Password = TestSecrets.Password,
            HostKeyVerifier = SshHostKeyVerifier.FromDelegate((_, _) => ValueTask.FromResult(true)),
        }, leaveOpen: true, Timeout());
        await using var sftp = await client.OpenSftpAsync(Timeout());
        await test(sftp);
    }

    [Test]
    [Arguments(false, 1)]
    [Arguments(true, 1)]
    [Arguments(false, 2)]
    [Arguments(true, 2)]
    public async Task ADownloadedFile_IsNeverMoreOpenThanTheRemoteOne(bool existing, int segments)
    {
        if (OperatingSystem.IsWindows())
        {
            Skip.Test("Unix modes only.");
            return;
        }

        var local = Path.Combine(_dir, "secret");
        if (existing)
        {
            await File.WriteAllTextAsync(local, "old");
            File.SetUnixFileMode(local, Public);
        }

        var seen = new ConcurrentBag<UnixFileMode>();
        var files = new FakeSftpServer
        {
            FailReadAt = _ =>
            {
                seen.Add(ModeOf(local));
                return false;
            },
        };
        files.AddFile(Home + "/secret", new byte[segments > 1 ? 3 * 1024 * 1024 : 1000]);
        files.SetMode(Home + "/secret", 0x100); // 0400
        await RunAsync(files, sftp => sftp.DownloadFileAsync("secret", local, new SftpTransferOptions { Preserve = true, Segments = segments }, Timeout()));

        await Assert.That(seen).IsNotEmpty();
        await Assert.That(seen.All(mode => (mode & Others) == 0)).IsTrue();
        await Assert.That(File.GetUnixFileMode(local)).IsEqualTo(UnixFileMode.UserRead);
    }

    [Test]
    public async Task AFailedDownload_KeptForResuming_IsNotReadableByOthers()
    {
        if (OperatingSystem.IsWindows())
        {
            Skip.Test("Unix modes only.");
            return;
        }

        var local = Path.Combine(_dir, "secret");
        var files = new FakeSftpServer { FailReadAt = _ => true };
        files.AddFile(Home + "/secret", new byte[1000]);
        files.SetMode(Home + "/secret", 0x180); // 0600
        await RunAsync(files, async sftp => await Assert.That(async () => await sftp.DownloadFileAsync("secret", local,
            new SftpTransferOptions { Preserve = true, Resume = true }, Timeout())).Throws<SftpException>());

        await Assert.That(File.GetUnixFileMode(local)).IsEqualTo(Private);
    }

    [Test]
    [Arguments(false, 1)]
    [Arguments(true, 1)]
    [Arguments(false, 4)]
    [Arguments(true, 4)]
    public async Task ADownloadedDirectory_IsNeverMoreOpenThanTheRemoteOne(bool existing, int concurrency)
    {
        if (OperatingSystem.IsWindows())
        {
            Skip.Test("Unix modes only.");
            return;
        }

        // The file is readable by everyone, in a directory only its owner can enter.
        var target = Path.Combine(_dir, "tree");
        var directory = Path.Combine(target, "private");
        if (existing)
        {
            Directory.CreateDirectory(directory);
            File.SetUnixFileMode(directory, PublicDirectory);
        }

        var seen = new ConcurrentBag<UnixFileMode>();
        var files = new FakeSftpServer
        {
            FailReadAt = _ =>
            {
                seen.Add(ModeOf(directory));
                return false;
            },
        };
        files.AddDirectory(Home + "/tree");
        files.AddDirectory(Home + "/tree/private");
        files.SetMode(Home + "/tree/private", 0x1C0); // 0700
        files.AddFile(Home + "/tree/private/f", new byte[1000]);
        await RunAsync(files, sftp => sftp.DownloadDirectoryAsync("tree", target,
            new SftpTransferOptions { Preserve = true, MaxConcurrentFiles = concurrency }, Timeout()));

        await Assert.That(seen).IsNotEmpty();
        await Assert.That(seen.All(mode => (mode & Others) == 0)).IsTrue();
        await Assert.That(File.GetUnixFileMode(directory)).IsEqualTo(PrivateDirectory);
    }

    [Test]
    [Arguments(1)]
    [Arguments(2)]
    public async Task AnUploadedFile_IsCreatedWithItsPermissions(int segments)
    {
        if (OperatingSystem.IsWindows())
        {
            Skip.Test("Unix modes only.");
            return;
        }

        var local = Path.Combine(_dir, "secret");
        await File.WriteAllBytesAsync(local, new byte[segments > 1 ? 3 * 1024 * 1024 : 1000]);
        File.SetUnixFileMode(local, UnixFileMode.UserRead);
        var seen = new ConcurrentBag<uint?>();
        var files = new FakeSftpServer();
        files.FailWriteAt = _ =>
        {
            seen.Add(files.Mode(Home + "/secret"));
            return false;
        };
        await RunAsync(files, sftp => sftp.UploadFileAsync(local, "secret", new SftpTransferOptions { Preserve = true, Segments = segments }, Timeout()));

        await Assert.That(seen).IsNotEmpty();
        await Assert.That(seen.All(mode => mode == 0x180)).IsTrue(); // 0600: the owner's write bit, while it is written
        await Assert.That(files.Mode(Home + "/secret")).IsEqualTo(0x100u);
    }

    [Test]
    [Arguments(1)]
    [Arguments(4)]
    public async Task AnUploadedDirectory_IsCreatedWithItsPermissions(int concurrency)
    {
        if (OperatingSystem.IsWindows())
        {
            Skip.Test("Unix modes only.");
            return;
        }

        var tree = Directory.CreateDirectory(Path.Combine(_dir, "tree")).FullName;
        var directory = Directory.CreateDirectory(Path.Combine(tree, "private")).FullName;
        await File.WriteAllBytesAsync(Path.Combine(directory, "f"), new byte[1000]);
        File.SetUnixFileMode(directory, PrivateDirectory);
        var seen = new ConcurrentBag<uint?>();
        var files = new FakeSftpServer();
        files.FailWriteAt = _ =>
        {
            seen.Add(files.Mode(Home + "/tree/private"));
            return false;
        };
        await RunAsync(files, sftp => sftp.UploadDirectoryAsync(tree, "tree",
            new SftpTransferOptions { Preserve = true, MaxConcurrentFiles = concurrency }, Timeout()));

        await Assert.That(seen).IsNotEmpty();
        await Assert.That(seen.All(mode => mode == 0x1C0)).IsTrue();
    }
}
