using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Numerics;

namespace AzScope.Core.Analysis;

/// <summary>An IPv4 or IPv6 CIDR prefix with containment checks for longest-prefix matching.</summary>
public readonly record struct IpPrefix(BigInteger Network, int Length, bool IsV6)
{
    public int Bits => IsV6 ? 128 : 32;

    // Route matching parses the same few thousand prefixes millions of times on a large estate (P1-7), so parses are cached.
    private static readonly ConcurrentDictionary<string, (bool Ok, IpPrefix Prefix)> ParseCache = new(StringComparer.Ordinal);
    private static int _cached;
    private static readonly BigInteger[] V4Masks = Enumerable.Range(0, 33).Select(l => BuildMask(l, 32)).ToArray();
    private static readonly BigInteger[] V6Masks = Enumerable.Range(0, 129).Select(l => BuildMask(l, 128)).ToArray();

    public static bool TryParse(string? text, out IpPrefix prefix)
    {
        prefix = default;
        if (string.IsNullOrWhiteSpace(text)) return false;
        if (!ParseCache.TryGetValue(text, out var hit))
        {
            // Counting a ConcurrentDictionary takes every lock, so keep a separate count to bound the cache.
            if (Interlocked.Increment(ref _cached) > 200_000) { ParseCache.Clear(); Interlocked.Exchange(ref _cached, 0); }
            hit = ParseCache.GetOrAdd(text, static t => ParseUncached(t, out var x) ? (true, x) : (false, default));
        }
        var (ok, p) = hit;
        prefix = p;
        return ok;
    }

    private static bool ParseUncached(string text, out IpPrefix prefix)
    {
        prefix = default;
        text = text.Trim();
        var slash = text.IndexOf('/');
        var addrText = slash >= 0 ? text[..slash] : text;
        if (!IPAddress.TryParse(addrText, out var addr)) return false;
        bool v6 = addr.AddressFamily == AddressFamily.InterNetworkV6;
        int bits = v6 ? 128 : 32;
        int len = bits;
        if (slash >= 0 && (!int.TryParse(text[(slash + 1)..], out len) || len < 0 || len > bits)) return false;
        var value = ToBig(addr);
        var mask = Mask(len, bits);
        prefix = new IpPrefix(value & mask, len, v6);
        return true;
    }

    public static IpPrefix Parse(string text) =>
        TryParse(text, out var p) ? p : throw new FormatException($"Not an IP prefix: {text}");

    public bool Contains(IpPrefix other) =>
        other.IsV6 == IsV6 && other.Length >= Length && (other.Network & Mask(Length, Bits)) == Network;

    public bool Contains(string address) => TryParse(address, out var p) && Contains(p);

    public bool Overlaps(IpPrefix other) => Contains(other) || other.Contains(this);

    public string FirstAddress => ToAddress(Network, IsV6).ToString();

    /// <summary>An address inside the prefix that is not the network address, used as a probe.</summary>
    public string ProbeAddress
    {
        get
        {
            if (Length >= Bits - 1) return FirstAddress;
            return ToAddress(Network + 4, IsV6).ToString();
        }
    }

    public override string ToString() => $"{ToAddress(Network, IsV6)}/{Length}";

    private static BigInteger Mask(int len, int bits) => bits == 32 ? V4Masks[len] : V6Masks[len];

    private static BigInteger BuildMask(int len, int bits)
    {
        if (len == 0) return BigInteger.Zero;
        var all = (BigInteger.One << bits) - 1;
        return all ^ ((BigInteger.One << (bits - len)) - 1);
    }

    private static BigInteger ToBig(IPAddress addr)
    {
        var bytes = addr.GetAddressBytes();
        var be = new byte[bytes.Length + 1];
        for (int i = 0; i < bytes.Length; i++) be[i] = bytes[bytes.Length - 1 - i];
        return new BigInteger(be);
    }

    private static IPAddress ToAddress(BigInteger value, bool v6)
    {
        int n = v6 ? 16 : 4;
        var le = value.ToByteArray();
        var bytes = new byte[n];
        for (int i = 0; i < n && i < le.Length; i++) bytes[n - 1 - i] = le[i];
        return new IPAddress(bytes);
    }
}
