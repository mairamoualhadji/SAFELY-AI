using System.IO.Compression;
using System.Security.Cryptography;
using SafelyAI.Antivirus.SignatureEngine;

namespace SafelyAI.Antivirus.FileScanner;

/// <summary>Checks hashes of files inside ZIP containers without extracting or executing them.</summary>
internal sealed class ArchiveSignatureScanner(SignatureDatabase signatures)
{
    private const int MaxEntries = 4_096;
    private const long MaxEntryBytes = 32L * 1024 * 1024;
    private const long MaxTotalExpandedBytes = 128L * 1024 * 1024;

    public async Task<ArchiveScanResult> ScanAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            await using var file = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 64 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            if (!HasZipHeader(file)) return new(false, null);

            using var archive = new ZipArchive(file, ZipArchiveMode.Read, leaveOpen: true);
            if (archive.Entries.Count > MaxEntries) return new(true, null);

            long expandedBytes = 0;
            foreach (var entry in archive.Entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (string.IsNullOrEmpty(entry.Name)) continue;
                if (entry.Length > MaxEntryBytes || expandedBytes + entry.Length > MaxTotalExpandedBytes)
                    return new(true, null);

                await using var content = entry.Open();
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var contentSignature = new ContentSignatureMatcher();
                var buffer = new byte[64 * 1024];
                long entryBytes = 0;
                while (true)
                {
                    var read = await content.ReadAsync(buffer, cancellationToken);
                    if (read == 0) break;
                    entryBytes += read;
                    expandedBytes += read;
                    if (entryBytes > MaxEntryBytes || expandedBytes > MaxTotalExpandedBytes)
                        return new(true, null);
                    hash.AppendData(buffer, 0, read);
                    contentSignature.Append(buffer, read);
                }

                var digest = Convert.ToHexString(hash.GetHashAndReset());
                if (contentSignature.IsMatch)
                    return new(false, new(ContentSignatureMatcher.EicarName, entry.FullName, digest));
                if (signatures.TryMatch(digest, out var name))
                    return new(false, new(name, entry.FullName, digest));
            }

            return new(false, null);
        }
        catch (OperationCanceledException) { throw; }
        catch (InvalidDataException) { return new(true, null); }
        catch (IOException) { return new(true, null); }
        catch (UnauthorizedAccessException) { return new(true, null); }
    }

    private static bool HasZipHeader(Stream stream)
    {
        Span<byte> header = stackalloc byte[4];
        if (stream.Read(header) != header.Length) return false;
        stream.Position = 0;
        return header[0] == (byte)'P' && header[1] == (byte)'K'
            && ((header[2] == 3 && header[3] == 4)
                || (header[2] == 5 && header[3] == 6)
                || (header[2] == 7 && header[3] == 8));
    }
}

internal sealed record ArchiveSignatureMatch(string Name, string EntryPath, string EntrySha256);
internal sealed record ArchiveScanResult(bool Incomplete, ArchiveSignatureMatch? Match);
