// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Security.Cryptography;
using System.Text;
using Innvt.Framework.Contracts.Crypto;
using Org.BouncyCastle.Math.EC.Rfc8032;

namespace Folium.Core.Crypto;

/// <summary>
/// Constant-time IETF RFC 8032 Ed25519 + NSA CNSA 2.0 FIPS 204 ML-DSA-87 + Composite
/// <c>Ed25519 + ML-DSA-87</c> cryptographic facade backed by Innvt Framework's
/// <see cref="BouncyCastlePqcCryptoProvider"/> (<c>Innvt.Framework.Contracts.Crypto</c>).
/// Zero hand-rolled variable-time arbitrary-precision curve arithmetic; enforces canonical
/// <c>S &lt; L</c> scalars, full public-key small-order validation, and deterministic
/// <see cref="CryptographicOperations.ZeroMemory"/> cleanup of secret key material.
/// Also provides W3C <c>did:key</c> (<c>0xed01</c> multicodec + Base58BTC), SHA-256/SHA-512
/// anchoring, 24-word recovery phrase mapping, and 2-of-3 Shamir GF(256) secret sharing.
/// </summary>
public static class Ed25519Pure
{
    private const string Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    private static readonly byte[] DemoFixtureHkdfSalt = "folium-nonproduction-test-demo-fixture-salt-v2"u8.ToArray();

    private static readonly BouncyCastlePqcCryptoProvider DefaultPqcProvider = new(preferNativeNet10: true);

    public static IPqcCryptoProvider PqcProvider => DefaultPqcProvider;

    public readonly record struct Ed25519KeyPair(byte[] Seed32, byte[] PublicKey32, string DidKey);

    public readonly record struct CompositePqcKeyPair(
        byte[] Ed25519Seed32,
        byte[] Ed25519PublicKey32,
        string DidKey,
        byte[] MlDsa87Seed32,
        byte[] MlDsa87PublicKey2592);

    /// <summary>
    /// Generates a fresh cryptographically random user/wallet Ed25519 key pair via OS CSPRNG
    /// (<see cref="RandomNumberGenerator.Fill"/>). Always use this for real user identities.
    /// </summary>
    public static Ed25519KeyPair GenerateKeyPair()
    {
        var seed = new byte[InnvtPqcConstants.Ed25519PrivateKeyBytes];
        RandomNumberGenerator.Fill(seed);
        try
        {
            return FromSeed(seed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    /// <summary>
    /// Generates a fresh cryptographically random Composite <c>Ed25519 + ML-DSA-87</c> key pair via OS CSPRNG
    /// (<see cref="RandomNumberGenerator.Fill"/>). Always use this for real production issuer/user identities.
    /// </summary>
    public static CompositePqcKeyPair GenerateCompositePqcKeyPair()
    {
        var edSeed = new byte[InnvtPqcConstants.Ed25519PrivateKeyBytes];
        var mlSeed = DefaultPqcProvider.GenerateMlDsa87Seed32();
        RandomNumberGenerator.Fill(edSeed);
        try
        {
            return FromCompositeSeeds(edSeed, mlSeed);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(edSeed);
            CryptographicOperations.ZeroMemory(mlSeed);
        }
    }

    /// <summary>
    /// Derives a deterministic 32-byte seed via domain-separated HKDF-SHA512 strictly for
    /// unit test vectors and offline UI preview fixtures — NEVER for real user wallet identities.
    /// </summary>
    public static byte[] DeriveTestOrDemoFixtureSeed32(string domain, string label)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(domain);
        ArgumentException.ThrowIfNullOrWhiteSpace(label);
        var ikm = Encoding.UTF8.GetBytes($"{domain}:{label}");
        var info = Encoding.UTF8.GetBytes($"folium-fixture-only|{domain}");
        var output = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm, output, DemoFixtureHkdfSalt, info);
        return output;
    }

    public static Ed25519KeyPair FromSeed(ReadOnlySpan<byte> seed32)
    {
        if (seed32.Length != InnvtPqcConstants.Ed25519PrivateKeyBytes)
            throw new ArgumentException("Ed25519 seed must be exactly 32 bytes.", nameof(seed32));

        var seedCopy = seed32.ToArray();
        var pub = DerivePublicKey(seedCopy);
        var did = EncodeDidKey(pub);
        return new Ed25519KeyPair(seedCopy, pub, did);
    }

    public static CompositePqcKeyPair FromCompositeSeeds(ReadOnlySpan<byte> edSeed32, ReadOnlySpan<byte> mlDsa87Seed32)
    {
        if (edSeed32.Length != InnvtPqcConstants.Ed25519PrivateKeyBytes)
            throw new ArgumentException("Ed25519 seed must be exactly 32 bytes.", nameof(edSeed32));
        if (mlDsa87Seed32.Length != InnvtPqcConstants.MlDsa87SeedBytes)
            throw new ArgumentException("ML-DSA-87 seed must be exactly 32 bytes.", nameof(mlDsa87Seed32));

        var edSeedCopy = edSeed32.ToArray();
        var mlSeedCopy = mlDsa87Seed32.ToArray();
        var edPub = DerivePublicKey(edSeedCopy);
        var did = EncodeDidKey(edPub);
        var (mlPub, mlExpandedPriv) = DefaultPqcProvider.ImportMlDsa87FromSeed(mlSeedCopy);
        CryptographicOperations.ZeroMemory(mlExpandedPriv);
        return new CompositePqcKeyPair(edSeedCopy, edPub, did, mlSeedCopy, mlPub);
    }

    public static byte[] DerivePublicKey(ReadOnlySpan<byte> seed32)
    {
        if (seed32.Length != InnvtPqcConstants.Ed25519PrivateKeyBytes)
            throw new ArgumentException("Ed25519 seed must be exactly 32 bytes.", nameof(seed32));

        var seedCopy = seed32.ToArray();
        try
        {
            var pub = new byte[InnvtPqcConstants.Ed25519PublicKeyBytes];
            Ed25519.GeneratePublicKey(seedCopy, 0, pub, 0);
            return pub;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seedCopy);
        }
    }

    /// <summary>
    /// Constant-time RFC 8032 Ed25519 signing via <see cref="BouncyCastlePqcCryptoProvider"/>.
    /// </summary>
    public static byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> seed32) =>
        DefaultPqcProvider.Sign(InnvtPqcSignatureAlgorithm.Ed25519, seed32, message);

    /// <summary>
    /// Constant-time RFC 8032 Ed25519 verification via <see cref="BouncyCastlePqcCryptoProvider"/>,
    /// rejecting non-canonical <c>S &gt;= L</c> scalars and small-order torsion public keys.
    /// </summary>
    public static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature64, ReadOnlySpan<byte> publicKey32) =>
        DefaultPqcProvider.Verify(InnvtPqcSignatureAlgorithm.Ed25519, publicKey32, message, signature64);

    /// <summary>
    /// Signs <paramref name="message"/> with Innvt Framework's domain-separated Composite
    /// <c>Ed25519 + ML-DSA-87</c> scheme (<c>4691 B</c> = <c>edSig64 || mlDsa87Sig4627</c>).
    /// </summary>
    public static byte[] SignCompositeEd25519MlDsa87(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> edSeed32,
        ReadOnlySpan<byte> mlDsa87PrivateOrSeed,
        ReadOnlySpan<byte> context)
    {
        if (edSeed32.Length != InnvtPqcConstants.Ed25519PrivateKeyBytes)
            throw new ArgumentException("Ed25519 seed must be 32 bytes.", nameof(edSeed32));
        if (mlDsa87PrivateOrSeed.Length != InnvtPqcConstants.MlDsa87SeedBytes &&
            mlDsa87PrivateOrSeed.Length != InnvtPqcConstants.MlDsa87PrivateKeyBytes)
        {
            throw new ArgumentException("ML-DSA-87 private key must be 32 bytes (seed) or 4896 bytes (expanded).", nameof(mlDsa87PrivateOrSeed));
        }

        var compositePriv = new byte[edSeed32.Length + mlDsa87PrivateOrSeed.Length];
        try
        {
            edSeed32.CopyTo(compositePriv.AsSpan(0, InnvtPqcConstants.Ed25519PrivateKeyBytes));
            mlDsa87PrivateOrSeed.CopyTo(compositePriv.AsSpan(InnvtPqcConstants.Ed25519PrivateKeyBytes));
            return DefaultPqcProvider.Sign(InnvtPqcSignatureAlgorithm.CompositeEd25519MlDsa87, compositePriv, message, context);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(compositePriv);
        }
    }

    /// <summary>
    /// Verifies a <c>4691 B</c> Composite <c>Ed25519 + ML-DSA-87</c> signature unconditionally across
    /// both classical Ed25519 and FIPS 204 ML-DSA-87 components using <see cref="BouncyCastlePqcCryptoProvider"/>.
    /// </summary>
    public static bool VerifyCompositeEd25519MlDsa87(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> compositeSignature4691,
        ReadOnlySpan<byte> edPublicKey32,
        ReadOnlySpan<byte> mlDsa87PublicKey2592,
        ReadOnlySpan<byte> context)
    {
        if (compositeSignature4691.Length != InnvtPqcConstants.CompositeEd25519MlDsa87SignatureBytes ||
            edPublicKey32.Length != InnvtPqcConstants.Ed25519PublicKeyBytes ||
            mlDsa87PublicKey2592.Length != InnvtPqcConstants.MlDsa87PublicKeyBytes)
        {
            return false;
        }

        var compositePub = new byte[InnvtPqcConstants.CompositeEd25519MlDsa87PublicKeyBytes];
        edPublicKey32.CopyTo(compositePub.AsSpan(0, InnvtPqcConstants.Ed25519PublicKeyBytes));
        mlDsa87PublicKey2592.CopyTo(compositePub.AsSpan(InnvtPqcConstants.Ed25519PublicKeyBytes));
        return DefaultPqcProvider.Verify(
            InnvtPqcSignatureAlgorithm.CompositeEd25519MlDsa87,
            compositePub,
            message,
            compositeSignature4691,
            context);
    }

    /// <summary>
    /// Encodes a 32-byte Ed25519 public key into a W3C <c>did:key:z6Mk...</c> identifier
    /// using multicodec <c>0xed 0x01</c> + Base58BTC.
    /// </summary>
    public static string EncodeDidKey(ReadOnlySpan<byte> publicKey32)
    {
        if (publicKey32.Length != InnvtPqcConstants.Ed25519PublicKeyBytes)
            throw new ArgumentException("Ed25519 public key must be 32 bytes.", nameof(publicKey32));

        var prefixed = new byte[34];
        prefixed[0] = 0xed;
        prefixed[1] = 0x01;
        publicKey32.CopyTo(prefixed.AsSpan(2));
        return "did:key:z" + EncodeBase58(prefixed);
    }

    public static bool TryDecodeDidKey(string? didKey, out byte[] publicKey32)
    {
        publicKey32 = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(didKey) || !didKey.StartsWith("did:key:z", StringComparison.Ordinal))
            return false;

        var multibase = didKey["did:key:z".Length..];
        var hashIdx = multibase.IndexOf('#', StringComparison.Ordinal);
        if (hashIdx >= 0)
            multibase = multibase[..hashIdx];

        if (!TryDecodeBase58(multibase, out var decoded))
            return false;

        if (decoded.Length != 34 || decoded[0] != 0xed || decoded[1] != 0x01)
            return false;

        publicKey32 = decoded[2..34];
        return true;
    }

    public static string ComputeSha256Hex(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    public static string ComputeSha256Hex(string utf8Text) =>
        ComputeSha256Hex(Encoding.UTF8.GetBytes(utf8Text));

    public static string ComputeSha512Hex(ReadOnlySpan<byte> bytes) =>
        Convert.ToHexString(DefaultPqcProvider.HashSha512(bytes)).ToLowerInvariant();

    /// <summary>
    /// Deterministic reversible 24-word offline recovery phrase encoder for a 32-byte Ed25519 seed
    /// (with SHA-256 8-bit checksum verification).
    /// </summary>
    public static string EncodeRecoveryKitPhrase(ReadOnlySpan<byte> seed32)
    {
        if (seed32.Length != 32)
            throw new ArgumentException("Seed must be 32 bytes.", nameof(seed32));

        var bytes = new byte[33];
        try
        {
            var checksum = SHA256.HashData(seed32)[0];
            seed32.CopyTo(bytes);
            bytes[32] = checksum;

            // 33 bytes = 264 bits = 24 x 11-bit indices (exact BIP-39 24-word bit packing)
            var words = new string[24];
            for (var i = 0; i < 24; i++)
            {
                var idx = Read11Bits(bytes, i * 11);
                words[i] = $"{WordRoots[idx / 64]}-{WordSuffixes[idx % 64]}";
            }
            return string.Join(' ', words);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static bool TryDecodeRecoveryKitPhrase(string phrase, out byte[] seed32)
    {
        seed32 = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(phrase))
            return false;

        var tokens = phrase.Split([' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length != 24)
            return false;

        var bytes = new byte[33];
        try
        {
            for (var i = 0; i < 24; i++)
            {
                var parts = tokens[i].Split('-');
                if (parts.Length != 2)
                    return false;

                var hi = Array.IndexOf(WordRoots, parts[0]);
                var lo = Array.IndexOf(WordSuffixes, parts[1]);
                if (hi < 0 || lo < 0)
                    return false;

                Write11Bits(bytes, i * 11, (hi << 6) | lo);
            }

            var candidateSeed = bytes[..32];
            var expectedChecksum = SHA256.HashData(candidateSeed)[0];
            if (bytes[32] != expectedChecksum)
            {
                CryptographicOperations.ZeroMemory(candidateSeed);
                return false;
            }

            seed32 = candidateSeed;
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    /// <summary>
    /// 2-of-3 Shamir Secret Sharing over GF(256) (AES irreducible polynomial 0x11B).
    /// Any 2 shards reconstruct the exact 32-byte Ed25519 seed; any 1 shard reveals zero information.
    /// </summary>
    public static (string Shard1, string Shard2, string Shard3) SplitSeedShamir2Of3(ReadOnlySpan<byte> seed32)
    {
        if (seed32.Length != 32)
            throw new ArgumentException("Seed must be 32 bytes.", nameof(seed32));

        var slopes = new byte[32];
        var s1 = new byte[33];
        var s2 = new byte[33];
        var s3 = new byte[33];
        try
        {
            RandomNumberGenerator.Fill(slopes);
            s1[0] = 1;
            s2[0] = 2;
            s3[0] = 3;

            for (var i = 0; i < 32; i++)
            {
                s1[i + 1] = (byte)(seed32[i] ^ GfMul(slopes[i], 1));
                s2[i + 1] = (byte)(seed32[i] ^ GfMul(slopes[i], 2));
                s3[i + 1] = (byte)(seed32[i] ^ GfMul(slopes[i], 3));
            }

            return (
                $"folium-shard-v1:1:{Convert.ToHexString(s1).ToLowerInvariant()}",
                $"folium-shard-v1:2:{Convert.ToHexString(s2).ToLowerInvariant()}",
                $"folium-shard-v1:3:{Convert.ToHexString(s3).ToLowerInvariant()}"
            );
        }
        finally
        {
            CryptographicOperations.ZeroMemory(slopes);
            CryptographicOperations.ZeroMemory(s1);
            CryptographicOperations.ZeroMemory(s2);
            CryptographicOperations.ZeroMemory(s3);
        }
    }

    public static byte[] ReconstructSeedShamir2Of3(string shardA, string shardB)
    {
        var a = ParseShard(shardA);
        var b = ParseShard(shardB);
        try
        {
            if (a[0] == b[0])
                throw new ArgumentException("Two distinct Shamir shards are required to reconstruct the Global ID seed.");

            var x1 = a[0];
            var x2 = b[0];
            var denomInv = GfInv((byte)(x1 ^ x2));
            var l1 = GfMul(x2, denomInv);
            var l2 = GfMul(x1, denomInv);

            var seed = new byte[32];
            for (var i = 0; i < 32; i++)
                seed[i] = (byte)(GfMul(a[i + 1], l1) ^ GfMul(b[i + 1], l2));
            return seed;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(a);
            CryptographicOperations.ZeroMemory(b);
        }
    }

    private static byte[] ParseShard(string shard)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shard);
        var parts = shard.Trim().Split(':');
        if (parts.Length != 3 || parts[0] != "folium-shard-v1")
            throw new FormatException("Invalid Folium Shamir recovery shard format.");
        var raw = Convert.FromHexString(parts[2]);
        if (raw.Length != 33 || raw[0] is < 1 or > 3)
            throw new FormatException("Invalid Folium Shamir recovery shard payload.");
        return raw;
    }

    private static byte GfMul(byte a, byte b)
    {
        byte p = 0;
        byte aa = a;
        byte bb = b;
        for (var i = 0; i < 8; i++)
        {
            if ((bb & 1) != 0)
                p ^= aa;
            var hi = (aa & 0x80) != 0;
            aa <<= 1;
            if (hi)
                aa ^= 0x1b;
            bb >>= 1;
        }
        return p;
    }

    private static byte GfInv(byte a)
    {
        if (a == 0)
            throw new DivideByZeroException("Zero has no multiplicative inverse in GF(256).");
        byte res = 1;
        byte baseVal = a;
        var exp = 254;
        while (exp > 0)
        {
            if ((exp & 1) != 0)
                res = GfMul(res, baseVal);
            baseVal = GfMul(baseVal, baseVal);
            exp >>= 1;
        }
        return res;
    }

    private static string EncodeBase58(ReadOnlySpan<byte> data)
    {
        var leadingZeros = 0;
        while (leadingZeros < data.Length && data[leadingZeros] == 0)
            leadingZeros++;

        var digits = new byte[data.Length * 138 / 100 + 2];
        var digitsLen = 0;
        for (var i = leadingZeros; i < data.Length; i++)
        {
            int carry = data[i];
            for (var j = 0; j < digitsLen || carry != 0; j++)
            {
                carry += digits[j] * 256;
                digits[j] = (byte)(carry % 58);
                carry /= 58;
                if (j >= digitsLen)
                    digitsLen = j + 1;
            }
        }

        var result = new char[leadingZeros + digitsLen];
        for (var i = 0; i < leadingZeros; i++)
            result[i] = '1';
        for (var i = 0; i < digitsLen; i++)
            result[leadingZeros + i] = Base58Alphabet[digits[digitsLen - 1 - i]];
        return new string(result);
    }

    private static bool TryDecodeBase58(string text, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrEmpty(text))
            return false;

        var leadingOnes = 0;
        while (leadingOnes < text.Length && text[leadingOnes] == '1')
            leadingOnes++;

        var buf = new byte[text.Length * 733 / 1000 + 2];
        var bufLen = 0;
        for (var i = leadingOnes; i < text.Length; i++)
        {
            var carry = Base58Alphabet.IndexOf(text[i], StringComparison.Ordinal);
            if (carry < 0)
                return false;

            for (var j = 0; j < bufLen || carry != 0; j++)
            {
                carry += buf[j] * 58;
                buf[j] = (byte)(carry & 0xff);
                carry >>= 8;
                if (j >= bufLen)
                    bufLen = j + 1;
            }
        }

        bytes = new byte[leadingOnes + bufLen];
        for (var i = 0; i < bufLen; i++)
            bytes[leadingOnes + i] = buf[bufLen - 1 - i];
        return true;
    }

    private static int Read11Bits(byte[] buf, int bitOffset)
    {
        var val = 0;
        for (var b = 0; b < 11; b++)
        {
            var pos = bitOffset + b;
            var bit = (buf[pos / 8] >> (7 - (pos % 8))) & 1;
            val = (val << 1) | bit;
        }
        return val;
    }

    private static void Write11Bits(byte[] buf, int bitOffset, int val)
    {
        for (var b = 0; b < 11; b++)
        {
            var pos = bitOffset + b;
            var bit = (val >> (10 - b)) & 1;
            if (bit == 1)
                buf[pos / 8] |= (byte)(1 << (7 - (pos % 8)));
        }
    }

    // 32 distinct roots x 64 distinct suffixes = 2048 unique 11-bit recovery tokens
    private static readonly string[] WordRoots =
    [
        "anchor", "arch", "atlas", "beacon", "birch", "cedar", "cipher", "cliff",
        "cobalt", "crest", "delta", "ember", "facet", "folio", "forge", "glade",
        "granite", "harbor", "helix", "jade", "kernel", "ledger", "lotus", "meridian",
        "obsidian", "orbit", "prism", "quartz", "ridge", "seal", "summit", "verify"
    ];

    private static readonly string[] WordSuffixes =
    [
        "acorn", "amber", "anvil", "arrow", "aspen", "azure", "badge", "basalt",
        "blade", "bloom", "bridge", "brook", "cairn", "canal", "cedar", "chain",
        "chord", "cloak", "cloud", "compass", "coral", "crown", "crystal", "current",
        "dawn", "dune", "echo", "edge", "elm", "field", "flame", "flint",
        "flora", "frost", "gate", "grain", "grove", "haven", "hearth", "horizon",
        "ivory", "key", "knot", "lance", "leaf", "lens", "light", "linen",
        "lumen", "maple", "marsh", "meadow", "mint", "mirror", "moss", "nexus",
        "north", "oak", "opal", "palm", "path", "peak", "pearl", "pillar"
    ];
}
