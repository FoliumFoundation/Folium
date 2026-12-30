// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Folium / Innvt contributors.

using System.Collections.Immutable;
using System.Globalization;
using System.Text.Json;
using Folium.Core.Crypto;
using Folium.Core.Domain;
using Innvt.Framework.Contracts.Crypto;

namespace Folium.Core.Services;

/// <summary>
/// Cross-platform deterministic JSON serialization, parsing, and headless CLI verification helpers
/// for <c>Godha Connect v1</c> &lt;-&gt; <c>Folium</c> Dual-Key Composite <c>Ed25519 + ML-DSA-87</c>
/// Shotokan Belt W3C VC 2.0 bundles (<c>vc.json</c>, <c>did-web.json</c>, and optional W3C Bitstring
/// Status List <c>status-list.json</c>).
/// </summary>
public static class GodhaConnectShotokanJson
{
    private static readonly JsonSerializerOptions IndentedCamelCase = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
    };

    public static string SerializeCredential(GodhaShotokanBeltCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        var dto = new
        {
            credentialId = credential.CredentialId,
            certificateCode = credential.CertificateCode,
            tenantSlug = credential.TenantSlug,
            context = credential.Context.ToArray(),
            types = credential.Types.ToArray(),
            issuerDidWeb = credential.IssuerDidWeb,
            issuerName = credential.IssuerName,
            holderDid = credential.HolderDid,
            holderDisplayName = credential.HolderDisplayName,
            displayNameMode = credential.DisplayNameMode.ToString(),
            isMinor = credential.IsMinor,
            hasRevocableGuardianConsent = credential.HasRevocableGuardianConsent,
            rankOrAwardTitle = credential.RankOrAwardTitle,
            branchName = credential.BranchName,
            disciplinePackId = credential.DisciplinePackId,
            syllabusPackSha256 = credential.SyllabusPackSha256,
            ledgerRootSha256 = credential.LedgerRootSha256,
            memKernelTrustRingLabel = credential.MemKernelTrustRingLabel,
            ratifiedAtUtc = credential.RatifiedAtUtc.ToUniversalTime().ToString("O"),
            validUntilUtc = credential.ValidUntilUtc?.ToUniversalTime().ToString("O"),
            bitstringStatusListId = credential.BitstringStatusListId,
            bitstringStatusListIndex = credential.BitstringStatusListIndex,
            cryptosuite = credential.Cryptosuite,
            pqcCryptosuite = credential.PqcCryptosuite,
            compositeContext = credential.CompositeContext,
            additionalPublicMetadata = credential.AdditionalPublicMetadata
                .OrderBy(kv => kv.Key, StringComparer.Ordinal)
                .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.Ordinal),
            examinerProofs = credential.ExaminerProofs.Select(p => new
            {
                role = p.Role,
                officerDisplayName = p.OfficerDisplayName,
                verificationMethod = p.VerificationMethod,
                publicKeyDidKey = p.PublicKeyDidKey,
                signatureBase64 = p.SignatureBase64,
                pqcCryptosuite = p.PqcCryptosuite,
                compositeContext = p.CompositeContext,
                mldsa87PublicKeyBase64 = p.MlDsa87PublicKeyBase64,
                compositeSignatureBase64 = p.CompositeSignatureBase64,
                mldsa87SignatureBase64 = p.MlDsa87SignatureBase64,
            }).ToArray(),
        };
        return JsonSerializer.Serialize(dto, IndentedCamelCase);
    }

    public static string SerializeDidWebKeyDocument(GodhaDidWebKeyDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        var dto = new
        {
            didWeb = document.DidWeb,
            verificationMethodPublicKeys = document.VerificationMethodPublicKeys
                .OrderBy(kv => kv.Key, StringComparer.Ordinal)
                .ToDictionary(
                    kv => kv.Key,
                    kv => Convert.ToBase64String(kv.Value),
                    StringComparer.Ordinal),
            statusListPublicKey = document.StatusListPublicKey is { Length: > 0 } key
                ? Convert.ToBase64String(key)
                : null,
            verificationMethodMlDsa87PublicKeys = document.VerificationMethodMlDsa87PublicKeys is { Count: > 0 } mlMap
                ? mlMap
                    .OrderBy(kv => kv.Key, StringComparer.Ordinal)
                    .ToDictionary(
                        kv => kv.Key,
                        kv => Convert.ToBase64String(kv.Value),
                        StringComparer.Ordinal)
                : null,
            statusListMlDsa87PublicKey = document.StatusListMlDsa87PublicKey is { Length: > 0 } mlStatusKey
                ? Convert.ToBase64String(mlStatusKey)
                : null,
        };
        return JsonSerializer.Serialize(dto, IndentedCamelCase);
    }

    public static string SerializeStatusList(BitstringStatusListV1 statusList)
    {
        ArgumentNullException.ThrowIfNull(statusList);
        var dto = new
        {
            statusListId = statusList.StatusListId,
            issuerDid = statusList.IssuerDid,
            statusPurpose = statusList.StatusPurpose,
            capturedAtUtc = statusList.CapturedAtUtc.ToUniversalTime().ToString("O"),
            bitLength = statusList.BitLength,
            compressedBitstringBase64 = statusList.CompressedBitstringBase64,
            issuerSignatureBase64 = statusList.IssuerSignatureBase64,
        };
        return JsonSerializer.Serialize(dto, IndentedCamelCase);
    }

    public static GodhaShotokanBeltCredential DeserializeCredential(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            throw new FormatException("Credential JSON is empty.");

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new FormatException("Credential JSON root must be a JSON object.");

        if (TryGetPropertyCI(root, "credential", out var innerCred) && innerCred.ValueKind == JsonValueKind.Object)
            root = innerCred;

        var hasSubject = TryGetPropertyCI(root, "credentialSubject", out var subject) && subject.ValueKind == JsonValueKind.Object;
        var hasIssuerObj = TryGetPropertyCI(root, "issuer", out var issuerEl) && issuerEl.ValueKind == JsonValueKind.Object;
        var hasStatusObj = TryGetPropertyCI(root, "credentialStatus", out var statusEl) && statusEl.ValueKind == JsonValueKind.Object;

        var credentialId = GetStringAny(root, ["credentialId", "id"]) ?? string.Empty;
        var certificateCode = GetStringAny(root, ["certificateCode"])
            ?? (hasSubject ? GetStringAny(subject, ["certificateCode"]) : null)
            ?? string.Empty;
        var tenantSlug = GetStringAny(root, ["tenantSlug"])
            ?? (hasIssuerObj ? GetStringAny(issuerEl, ["tenantSlug"]) : null)
            ?? (hasSubject ? GetStringAny(subject, ["tenantSlug"]) : null)
            ?? string.Empty;

        var context = ReadStringArray(root, ["context", "@context"]);
        var types = ReadStringArray(root, ["types", "type"]);

        var issuerDidWeb = GetStringAny(root, ["issuerDidWeb"])
            ?? (hasIssuerObj ? GetStringAny(issuerEl, ["id", "didWeb"]) : GetStringAny(root, ["issuer"]))
            ?? string.Empty;
        var issuerName = GetStringAny(root, ["issuerName"])
            ?? (hasIssuerObj ? GetStringAny(issuerEl, ["name", "organizationName"]) : null)
            ?? string.Empty;

        var holderDid = GetStringAny(root, ["holderDid"])
            ?? (hasSubject ? GetStringAny(subject, ["id", "holderDid"]) : null)
            ?? string.Empty;
        var holderDisplayName = GetStringAny(root, ["holderDisplayName"])
            ?? (hasSubject ? GetStringAny(subject, ["holderDisplayName", "displayName"]) : null)
            ?? string.Empty;

        var displayNameMode = ReadDisplayNameMode(root, hasSubject ? subject : default);
        var isMinor = GetBoolAny(root, ["isMinor"])
            ?? (hasSubject ? GetBoolAny(subject, ["isMinor"]) : null)
            ?? false;
        var hasGuardianConsent = GetBoolAny(root, ["hasRevocableGuardianConsent"])
            ?? (hasSubject ? GetBoolAny(subject, ["hasRevocableGuardianConsent"]) : null)
            ?? false;

        var rankOrAwardTitle = GetStringAny(root, ["rankOrAwardTitle", "rankTitle"])
            ?? (hasSubject ? GetStringAny(subject, ["rankOrAwardTitle", "rankTitle", "rankDisplayTitle"]) : null)
            ?? string.Empty;
        var branchName = GetStringAny(root, ["branchName"])
            ?? (hasSubject ? GetStringAny(subject, ["branchName"]) : null)
            ?? (hasIssuerObj ? GetStringAny(issuerEl, ["branchName"]) : null);

        var disciplinePackId = GetStringAny(root, ["disciplinePackId"])
            ?? (hasSubject ? GetStringAny(subject, ["disciplinePackId"]) : null)
            ?? string.Empty;
        var syllabusPackSha256 = GetStringAny(root, ["syllabusPackSha256"])
            ?? (hasSubject ? GetStringAny(subject, ["syllabusPackSha256"]) : null)
            ?? string.Empty;
        var ledgerRootSha256 = GetStringAny(root, ["ledgerRootSha256", "gradingLedgerRootSha256"])
            ?? (hasSubject ? GetStringAny(subject, ["ledgerRootSha256", "gradingLedgerRootSha256"]) : null)
            ?? string.Empty;
        var trustRingLabel = GetStringAny(root, ["memKernelTrustRingLabel", "memKernelTrustRing"])
            ?? (hasSubject ? GetStringAny(subject, ["memKernelTrustRingLabel", "memKernelTrustRing"]) : null)
            ?? string.Empty;

        var ratifiedAtUtc = GetDateTimeOffsetAny(root, ["ratifiedAtUtc", "validFrom"])
            ?? throw new FormatException("Credential JSON missing valid 'ratifiedAtUtc' (or 'validFrom') timestamp.");
        var validUntilUtc = GetDateTimeOffsetAny(root, ["validUntilUtc", "validUntil"]);

        var statusListId = GetStringAny(root, ["bitstringStatusListId"])
            ?? (hasStatusObj ? GetStringAny(statusEl, ["statusListCredential", "statusListId"]) : null);
        var statusListIndex = GetIntAny(root, ["bitstringStatusListIndex"])
            ?? (hasStatusObj ? GetIntAny(statusEl, ["statusListIndex"]) : null);

        var proofs = ReadExaminerProofs(root, out var inferredCryptosuite, out var inferredPqcSuite, out var inferredContext);
        var cryptosuite = GetStringAny(root, ["cryptosuite"])
            ?? inferredCryptosuite
            ?? string.Empty;
        var pqcCryptosuite = GetStringAny(root, ["pqcCryptosuite"])
            ?? inferredPqcSuite;
        var compositeContext = GetStringAny(root, ["compositeContext", "pqcDomainContext", "pqcContext"])
            ?? inferredContext;

        var metadata = ReadStringDictionary(root, "additionalPublicMetadata");

        return new GodhaShotokanBeltCredential(
            CredentialId: credentialId,
            CertificateCode: certificateCode,
            TenantSlug: tenantSlug,
            Context: context,
            Types: types,
            IssuerDidWeb: issuerDidWeb,
            IssuerName: issuerName,
            HolderDid: holderDid,
            HolderDisplayName: holderDisplayName,
            DisplayNameMode: displayNameMode,
            IsMinor: isMinor,
            HasRevocableGuardianConsent: hasGuardianConsent,
            RankOrAwardTitle: rankOrAwardTitle,
            BranchName: branchName,
            DisciplinePackId: disciplinePackId,
            SyllabusPackSha256: syllabusPackSha256,
            LedgerRootSha256: ledgerRootSha256,
            MemKernelTrustRingLabel: trustRingLabel,
            RatifiedAtUtc: ratifiedAtUtc,
            ValidUntilUtc: validUntilUtc,
            BitstringStatusListId: statusListId,
            BitstringStatusListIndex: statusListIndex,
            Cryptosuite: cryptosuite,
            AdditionalPublicMetadata: metadata,
            ExaminerProofs: proofs,
            PqcCryptosuite: pqcCryptosuite,
            CompositeContext: compositeContext);
    }

    public static GodhaDidWebKeyDocument DeserializeDidWebKeyDocument(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            throw new FormatException("did:web key document JSON is empty.");

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new FormatException("did:web key document JSON root must be an object.");

        var didWeb = GetStringAny(root, ["didWeb", "id"])
            ?? throw new FormatException("did:web key document missing 'didWeb' (or 'id').");

        var keys = ImmutableDictionary.CreateBuilder<string, byte[]>(StringComparer.Ordinal);
        var mlDsaKeys = ImmutableDictionary.CreateBuilder<string, byte[]>(StringComparer.Ordinal);
        byte[]? statusKey = null;
        byte[]? statusMlDsaKey = null;

        // Format A: Folium/Godha DTO dictionaries
        if (TryGetPropertyCI(root, "verificationMethodPublicKeys", out var mapEl) && mapEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in mapEl.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String &&
                    TryParseEd25519PublicKey32(prop.Value.GetString(), out var keyBytes))
                {
                    keys[prop.Name] = keyBytes;
                }
            }
        }

        if ((TryGetPropertyCI(root, "verificationMethodMlDsa87PublicKeys", out var mlMapEl) ||
             TryGetPropertyCI(root, "mldsa87PublicKeys", out mlMapEl)) &&
            mlMapEl.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in mlMapEl.EnumerateObject())
            {
                if (prop.Value.ValueKind == JsonValueKind.String &&
                    TryParseMlDsa87PublicKey2592(prop.Value.GetString(), out var mlKeyBytes))
                {
                    mlDsaKeys[prop.Name] = mlKeyBytes;
                }
            }
        }

        // Format B: Standard W3C DID Core { "verificationMethod": [ { "id": "...", ... } ] }
        if (TryGetPropertyCI(root, "verificationMethod", out var vmArr) && vmArr.ValueKind == JsonValueKind.Array)
        {
            foreach (var vm in vmArr.EnumerateArray())
            {
                if (vm.ValueKind != JsonValueKind.Object)
                    continue;
                var vmId = GetStringAny(vm, ["id"]);
                if (string.IsNullOrWhiteSpace(vmId))
                    continue;

                var keyVal = GetStringAny(vm, ["publicKeyBase64", "publicKeyHex", "publicKeyMultibase", "publicKeyDidKey", "publicKey"]);
                if (TryParseEd25519PublicKey32(keyVal, out var keyBytes))
                {
                    keys[vmId] = keyBytes;
                    if (statusKey is null &&
                        (vmId.Contains("status", StringComparison.OrdinalIgnoreCase) ||
                         vmId.Contains("bitstring", StringComparison.OrdinalIgnoreCase)))
                    {
                        statusKey = keyBytes;
                    }
                }

                var mlKeyVal = GetStringAny(vm, ["mldsa87PublicKeyBase64", "mlDsa87PublicKeyBase64", "publicKeyMlDsa87Base64"]);
                if (TryParseMlDsa87PublicKey2592(mlKeyVal, out var mlBytes))
                {
                    mlDsaKeys[vmId] = mlBytes;
                    if (statusMlDsaKey is null &&
                        (vmId.Contains("status", StringComparison.OrdinalIgnoreCase) ||
                         vmId.Contains("bitstring", StringComparison.OrdinalIgnoreCase)))
                    {
                        statusMlDsaKey = mlBytes;
                    }
                }
            }
        }

        var explicitStatusKey = GetStringAny(root, ["statusListPublicKey", "statusListPublicKeyBase64", "statusListPublicKeyHex", "statusListPublicKeyDidKey"]);
        if (!string.IsNullOrWhiteSpace(explicitStatusKey))
        {
            if (!TryParseEd25519PublicKey32(explicitStatusKey, out var parsedStatusKey))
                throw new FormatException("did:web key document 'statusListPublicKey' is not a valid 32-byte Ed25519 public key.");
            statusKey = parsedStatusKey;
        }
        else
        {
            var statusVmRef = GetStringAny(root, ["statusListVerificationMethod"]);
            if (!string.IsNullOrWhiteSpace(statusVmRef) && keys.TryGetValue(statusVmRef, out var refKey))
                statusKey = refKey;
        }

        var explicitStatusMlKey = GetStringAny(root, ["statusListMlDsa87PublicKey", "statusListMlDsa87PublicKeyBase64"]);
        if (!string.IsNullOrWhiteSpace(explicitStatusMlKey))
        {
            if (!TryParseMlDsa87PublicKey2592(explicitStatusMlKey, out var parsedStatusMlKey))
                throw new FormatException("did:web key document 'statusListMlDsa87PublicKey' is not a valid 2592-byte ML-DSA-87 public key.");
            statusMlDsaKey = parsedStatusMlKey;
        }

        return new GodhaDidWebKeyDocument(
            DidWeb: didWeb,
            VerificationMethodPublicKeys: keys.ToImmutable(),
            StatusListPublicKey: statusKey,
            VerificationMethodMlDsa87PublicKeys: mlDsaKeys.Count > 0 ? mlDsaKeys.ToImmutable() : null,
            StatusListMlDsa87PublicKey: statusMlDsaKey);
    }

    public static BitstringStatusListV1 DeserializeStatusList(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
            throw new FormatException("Status list JSON is empty.");

        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new FormatException("Status list JSON root must be an object.");

        var statusListId = GetStringAny(root, ["statusListId", "id"])
            ?? throw new FormatException("Status list JSON missing 'statusListId' (or 'id').");

        string issuerDid;
        if (TryGetPropertyCI(root, "issuerDid", out var issuerDidEl) && issuerDidEl.ValueKind == JsonValueKind.String)
            issuerDid = issuerDidEl.GetString() ?? string.Empty;
        else if (TryGetPropertyCI(root, "issuer", out var issuerEl) && issuerEl.ValueKind == JsonValueKind.String)
            issuerDid = issuerEl.GetString() ?? string.Empty;
        else if (TryGetPropertyCI(root, "issuer", out var issuerObj) && issuerObj.ValueKind == JsonValueKind.Object)
            issuerDid = GetStringAny(issuerObj, ["id", "didWeb"]) ?? string.Empty;
        else
            throw new FormatException("Status list JSON missing 'issuerDid' (or 'issuer').");

        var purpose = GetStringAny(root, ["statusPurpose"]) ?? "revocation";
        var captured = GetDateTimeOffsetAny(root, ["capturedAtUtc", "validFrom"])
            ?? throw new FormatException("Status list JSON missing 'capturedAtUtc'.");
        var bitLength = GetIntAny(root, ["bitLength"]) ?? 16384;
        var compressedB64 = GetStringAny(root, ["compressedBitstringBase64", "encodedList"])
            ?? throw new FormatException("Status list JSON missing 'compressedBitstringBase64' (or 'encodedList').");
        var signatureB64 = GetStringAny(root, ["issuerSignatureBase64", "signatureBase64", "proofValueBase64"])
            ?? throw new FormatException("Status list JSON missing 'issuerSignatureBase64'.");

        return new BitstringStatusListV1(
            StatusListId: statusListId,
            IssuerDid: issuerDid,
            StatusPurpose: purpose,
            CapturedAtUtc: captured,
            BitLength: bitLength,
            CompressedBitstringBase64: compressedB64,
            IssuerSignatureBase64: signatureB64);
    }

    public static GodhaShotokanVerificationResult VerifyJsonOffline(
        string vcJson,
        string didWebJson,
        string? statusListJson = null,
        DateTimeOffset? evaluationUtc = null)
    {
        var credential = DeserializeCredential(vcJson);
        var didWebDoc = DeserializeDidWebKeyDocument(didWebJson);
        var statusList = string.IsNullOrWhiteSpace(statusListJson)
            ? null
            : DeserializeStatusList(statusListJson);

        return GodhaConnectShotokanVerifier.VerifyDualKeyShotokanBeltOffline(
            credential,
            didWebDoc,
            statusList,
            evaluationUtc);
    }

    public static GodhaShotokanVerificationResult VerifyFilesOffline(
        string vcJsonPath,
        string didWebJsonPath,
        string? statusListJsonPath = null,
        DateTimeOffset? evaluationUtc = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(vcJsonPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(didWebJsonPath);

        if (!File.Exists(vcJsonPath))
            throw new FileNotFoundException($"Credential JSON file not found: {vcJsonPath}", vcJsonPath);
        if (!File.Exists(didWebJsonPath))
            throw new FileNotFoundException($"did:web key document JSON file not found: {didWebJsonPath}", didWebJsonPath);
        if (!string.IsNullOrWhiteSpace(statusListJsonPath) && !File.Exists(statusListJsonPath))
            throw new FileNotFoundException($"Status list JSON file not found: {statusListJsonPath}", statusListJsonPath);

        var vcJson = File.ReadAllText(vcJsonPath);
        var didWebJson = File.ReadAllText(didWebJsonPath);
        var statusListJson = string.IsNullOrWhiteSpace(statusListJsonPath)
            ? null
            : File.ReadAllText(statusListJsonPath);

        return VerifyJsonOffline(vcJson, didWebJson, statusListJson, evaluationUtc);
    }

    /// <summary>
    /// Formats a deterministic 1-line machine-verifiable CLI verdict:
    /// <c>FOLIUM_VC_VERIFY: valid=&lt;True|False&gt; code=&lt;code&gt; trustRing=&lt;ring&gt; displayName="&lt;name&gt;" reason=&lt;reason&gt;</c>.
    /// </summary>
    public static string FormatCliVerdictLine(GodhaShotokanVerificationResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var code = SanitizeSingleToken(result.CertificateCode, "unknown");
        var ring = result.MemKernelRing.ToString();
        var displayName = SanitizeQuotedText(result.SafeDisplayName);
        var reason = result.IsCryptographicallyValid
            ? "ok"
            : SanitizeSingleLine($"{result.Status}:{(result.FailureReasons.IsEmpty ? "verification_failed" : string.Join("; ", result.FailureReasons))}");

        return $"FOLIUM_VC_VERIFY: valid={result.IsCryptographicallyValid} code={code} trustRing={ring} displayName=\"{displayName}\" reason={reason}";
    }

    public static string FormatCliErrorLine(string reason) =>
        $"FOLIUM_VC_VERIFY: valid=False code=unknown trustRing={FoliumTrustRing.UntrustedDraftOrNote} displayName=\"\" reason={SanitizeSingleLine(reason)}";

    public static bool TryParseEd25519PublicKey32(string? value, out byte[] publicKey32)
    {
        publicKey32 = [];
        if (string.IsNullOrWhiteSpace(value))
            return false;

        var trimmed = value.Trim();

        if (trimmed.StartsWith("did:key:", StringComparison.Ordinal))
            return Ed25519Pure.TryDecodeDidKey(trimmed, out publicKey32);

        if (trimmed.StartsWith("z6Mk", StringComparison.Ordinal))
            return Ed25519Pure.TryDecodeDidKey("did:key:" + trimmed, out publicKey32);

        if (trimmed.Length == 64 && IsHexString(trimmed))
        {
            publicKey32 = Convert.FromHexString(trimmed);
            return publicKey32.Length == InnvtPqcConstants.Ed25519PublicKeyBytes;
        }

        return TryDecodeBase64ExactLength(trimmed, InnvtPqcConstants.Ed25519PublicKeyBytes, out publicKey32);
    }

    public static bool TryParseMlDsa87PublicKey2592(string? value, out byte[] publicKey2592)
    {
        publicKey2592 = [];
        if (string.IsNullOrWhiteSpace(value))
            return false;

        var trimmed = value.Trim();
        if (trimmed.Length == InnvtPqcConstants.MlDsa87PublicKeyBytes * 2 && IsHexString(trimmed))
        {
            publicKey2592 = Convert.FromHexString(trimmed);
            return publicKey2592.Length == InnvtPqcConstants.MlDsa87PublicKeyBytes;
        }

        return TryDecodeBase64ExactLength(trimmed, InnvtPqcConstants.MlDsa87PublicKeyBytes, out publicKey2592);
    }

    private static bool TryDecodeBase64ExactLength(string trimmed, int expectedLength, out byte[] decoded)
    {
        decoded = [];
        try
        {
            var normalized = trimmed.Replace('-', '+').Replace('_', '/');
            var mod = normalized.Length % 4;
            if (mod == 2) normalized += "==";
            else if (mod == 3) normalized += "=";
            else if (mod == 1) return false;

            var bytes = Convert.FromBase64String(normalized);
            if (bytes.Length == expectedLength)
            {
                decoded = bytes;
                return true;
            }
        }
        catch (FormatException)
        {
        }

        return false;
    }

    private static bool IsHexString(string value)
    {
        foreach (var ch in value)
        {
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')))
                return false;
        }
        return true;
    }

    private static GodhaPublicDisplayNameMode ReadDisplayNameMode(JsonElement root, JsonElement subject)
    {
        if (TryReadDisplayNameModeFrom(root, out var mode))
            return mode;
        if (subject.ValueKind == JsonValueKind.Object && TryReadDisplayNameModeFrom(subject, out mode))
            return mode;
        return GodhaPublicDisplayNameMode.InitialsOnly;
    }

    private static bool TryReadDisplayNameModeFrom(JsonElement obj, out GodhaPublicDisplayNameMode mode)
    {
        mode = GodhaPublicDisplayNameMode.InitialsOnly;
        if (!TryGetPropertyCI(obj, "displayNameMode", out var el))
            return false;

        if (el.ValueKind == JsonValueKind.String)
            return Enum.TryParse(el.GetString(), ignoreCase: true, out mode);

        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var num) &&
            Enum.IsDefined((GodhaPublicDisplayNameMode)num))
        {
            mode = (GodhaPublicDisplayNameMode)num;
            return true;
        }

        return false;
    }

    private static ImmutableArray<GodhaExaminerProof> ReadExaminerProofs(
        JsonElement root,
        out string? inferredCryptosuite,
        out string? inferredPqcSuite,
        out string? inferredContext)
    {
        inferredCryptosuite = null;
        inferredPqcSuite = null;
        inferredContext = null;

        if (!TryGetPropertyCI(root, "examinerProofs", out var arrEl) &&
            !TryGetPropertyCI(root, "proof", out arrEl))
        {
            return ImmutableArray<GodhaExaminerProof>.Empty;
        }

        var builder = ImmutableArray.CreateBuilder<GodhaExaminerProof>();
        if (arrEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in arrEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object)
                    builder.Add(ParseExaminerProof(item, ref inferredCryptosuite, ref inferredPqcSuite, ref inferredContext));
            }
        }
        else if (arrEl.ValueKind == JsonValueKind.Object)
        {
            builder.Add(ParseExaminerProof(arrEl, ref inferredCryptosuite, ref inferredPqcSuite, ref inferredContext));
        }

        return builder.ToImmutable();
    }

    private static GodhaExaminerProof ParseExaminerProof(
        JsonElement item,
        ref string? inferredCryptosuite,
        ref string? inferredPqcSuite,
        ref string? inferredContext)
    {
        inferredCryptosuite ??= GetStringAny(item, ["cryptosuite"]);
        var pqcSuite = GetStringAny(item, ["pqcCryptosuite"]);
        var compositeContext = GetStringAny(item, ["compositeContext", "pqcDomainContext", "pqcContext", "context"]);
        inferredPqcSuite ??= pqcSuite;
        inferredContext ??= compositeContext;

        return new GodhaExaminerProof(
            Role: GetStringAny(item, ["role"]) ?? string.Empty,
            OfficerDisplayName: GetStringAny(item, ["officerDisplayName", "officerName"]) ?? string.Empty,
            VerificationMethod: GetStringAny(item, ["verificationMethod"]) ?? string.Empty,
            PublicKeyDidKey: GetStringAny(item, ["publicKeyDidKey"]) ?? string.Empty,
            SignatureBase64: GetStringAny(item, ["signatureBase64", "proofValueBase64", "proofValue"]) ?? string.Empty,
            PqcCryptosuite: pqcSuite,
            CompositeContext: compositeContext,
            MlDsa87PublicKeyBase64: GetStringAny(item, ["mldsa87PublicKeyBase64", "mlDsa87PublicKeyBase64"]),
            CompositeSignatureBase64: GetStringAny(item, ["compositeSignatureBase64"]),
            MlDsa87SignatureBase64: GetStringAny(item, ["mldsa87SignatureBase64", "mlDsa87SignatureBase64"]));
    }

    private static ImmutableArray<string> ReadStringArray(JsonElement obj, ReadOnlySpan<string> names)
    {
        foreach (var name in names)
        {
            if (!TryGetPropertyCI(obj, name, out var el))
                continue;
            if (el.ValueKind == JsonValueKind.Array)
            {
                var builder = ImmutableArray.CreateBuilder<string>();
                foreach (var item in el.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                        builder.Add(s);
                }
                return builder.ToImmutable();
            }
            if (el.ValueKind == JsonValueKind.String && el.GetString() is { } single)
                return ImmutableArray.Create(single);
        }
        return ImmutableArray<string>.Empty;
    }

    private static ImmutableDictionary<string, string> ReadStringDictionary(JsonElement obj, string propertyName)
    {
        if (!TryGetPropertyCI(obj, propertyName, out var dictEl) || dictEl.ValueKind != JsonValueKind.Object)
            return ImmutableDictionary<string, string>.Empty;

        var builder = ImmutableDictionary.CreateBuilder<string, string>(StringComparer.Ordinal);
        foreach (var prop in dictEl.EnumerateObject())
        {
            builder[prop.Name] = prop.Value.ValueKind == JsonValueKind.String
                ? (prop.Value.GetString() ?? string.Empty)
                : prop.Value.GetRawText();
        }
        return builder.ToImmutable();
    }

    private static string? GetStringAny(JsonElement obj, ReadOnlySpan<string> names)
    {
        foreach (var name in names)
        {
            if (TryGetPropertyCI(obj, name, out var el) && el.ValueKind == JsonValueKind.String)
                return el.GetString();
        }
        return null;
    }

    private static bool? GetBoolAny(JsonElement obj, ReadOnlySpan<string> names)
    {
        foreach (var name in names)
        {
            if (TryGetPropertyCI(obj, name, out var el))
            {
                if (el.ValueKind == JsonValueKind.True) return true;
                if (el.ValueKind == JsonValueKind.False) return false;
            }
        }
        return null;
    }

    private static int? GetIntAny(JsonElement obj, ReadOnlySpan<string> names)
    {
        foreach (var name in names)
        {
            if (!TryGetPropertyCI(obj, name, out var el))
                continue;
            if (el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out var num))
                return num;
            if (el.ValueKind == JsonValueKind.String &&
                int.TryParse(el.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed))
            {
                return parsed;
            }
        }
        return null;
    }

    private static DateTimeOffset? GetDateTimeOffsetAny(JsonElement obj, ReadOnlySpan<string> names)
    {
        foreach (var name in names)
        {
            if (TryGetPropertyCI(obj, name, out var el) &&
                el.ValueKind == JsonValueKind.String &&
                DateTimeOffset.TryParse(el.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dto))
            {
                return dto;
            }
        }
        return null;
    }

    private static bool TryGetPropertyCI(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.ValueKind == JsonValueKind.Object)
        {
            if (obj.TryGetProperty(name, out value))
                return true;
            foreach (var prop in obj.EnumerateObject())
            {
                if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    value = prop.Value;
                    return true;
                }
            }
        }
        value = default;
        return false;
    }

    private static string SanitizeSingleToken(string? value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
            return fallback;
        var clean = SanitizeSingleLine(value).Replace(' ', '_');
        return string.IsNullOrEmpty(clean) ? fallback : clean;
    }

    private static string SanitizeQuotedText(string? value) =>
        SanitizeSingleLine(value ?? string.Empty).Replace("\"", "'", StringComparison.Ordinal);

    private static string SanitizeSingleLine(string value) =>
        value.Replace('\r', ' ').Replace('\n', ' ').Trim();
}
