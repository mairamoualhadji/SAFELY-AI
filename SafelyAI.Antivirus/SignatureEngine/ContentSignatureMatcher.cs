using System.Text;

namespace SafelyAI.Antivirus.SignatureEngine;

/// <summary>Streaming matcher for the harmless EICAR antivirus test string.</summary>
internal sealed class ContentSignatureMatcher
{
    public const string EicarName = "Signature de test EICAR (contenu)";
    private static readonly byte[] Pattern = Encoding.ASCII.GetBytes(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
    private static readonly int[] PrefixLengths = BuildPrefixLengths();
    private int _matchedLength;

    public bool IsMatch { get; private set; }

    public void Append(byte[] bytes, int count)
    {
        if (IsMatch) return;
        for (var i = 0; i < count; i++)
        {
            var value = bytes[i];
            while (_matchedLength > 0 && value != Pattern[_matchedLength])
                _matchedLength = PrefixLengths[_matchedLength - 1];

            if (value == Pattern[_matchedLength]) _matchedLength++;
            if (_matchedLength == Pattern.Length)
            {
                IsMatch = true;
                return;
            }
        }
    }

    private static int[] BuildPrefixLengths()
    {
        var lengths = new int[Pattern.Length];
        for (var i = 1; i < Pattern.Length; i++)
        {
            var matched = lengths[i - 1];
            while (matched > 0 && Pattern[i] != Pattern[matched]) matched = lengths[matched - 1];
            if (Pattern[i] == Pattern[matched]) matched++;
            lengths[i] = matched;
        }
        return lengths;
    }
}
