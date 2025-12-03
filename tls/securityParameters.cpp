#pragma once

#include "pch.h"
#include "securityParameters.h"


KeyShare::KeyShare(TLSNamedGroup g) : group(g) {

        LPCWSTR alg = TLSNamedGroupToBCryptAlg(g);
        ULONG bits = TLSNamedGroupToKeyBits(g);

        if (!alg)
            throw std::runtime_error("Unsupported TLS group");

        // Check OS support
        if (!SupportsAlgorithm(alg))
            throw std::runtime_error("Algorithm not supported on this Windows version");

        //
        // Open algorithm provider
        //
        if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&hAlg, alg, nullptr, 0)))
            throw std::runtime_error("BCryptOpenAlgorithmProvider failed");

        //
        // Generate ephemeral ECDH/ECDHE keypair
        //
        if (!NT_SUCCESS(BCryptGenerateKeyPair(hAlg, &hKey, bits, 0)))
        {
            BCryptCloseAlgorithmProvider(hAlg, 0);
            throw std::runtime_error("BCryptGenerateKeyPair failed");
        }

        if (!NT_SUCCESS(BCryptFinalizeKeyPair(hKey, 0)))
        {
            BCryptDestroyKey(hKey);
            BCryptCloseAlgorithmProvider(hAlg, 0);
            throw std::runtime_error("BCryptFinalizeKeyPair failed");
        }
    }

KeyShare::~KeyShare()
    {
        if (hKey) BCryptDestroyKey(hKey);
        if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    //
    // Export public key (for ClientHello KeyShare entry)
    //
    std::vector<uint8_t> KeyShare::getPublicKey()
    {
        DWORD cb = 0;

        if (!NT_SUCCESS(BCryptExportKey(
            hKey, nullptr,
            TLSNamedGroupToPublicBlobType(group),
            nullptr, 0, &cb, 0)))
        {
            throw std::runtime_error("Export public key size failed");
        }

        std::vector<uint8_t> out(cb);

        if (!NT_SUCCESS(BCryptExportKey(
            hKey, nullptr,
            TLSNamedGroupToPublicBlobType(group),
            out.data(), cb, &cb, 0)))
        {
            throw std::runtime_error("Export public key failed");
        }

        return out;
    }

    //
    // Compute shared secret (ECDH)
    //
    std::vector<uint8_t> KeyShare::deriveSharedSecret(const std::vector<uint8_t>& peerPub)
    {
        BCRYPT_KEY_HANDLE hPeer = nullptr;

        if (!NT_SUCCESS(BCryptImportKeyPair(
            hAlg, nullptr,
            TLSNamedGroupToPublicBlobType(group),
            &hPeer,
            (PUCHAR)peerPub.data(), (ULONG)peerPub.size(),
            0)))
        {
            throw std::runtime_error("Import peer public key failed");
        }

        BCRYPT_SECRET_HANDLE hSecret = nullptr;

        if (!NT_SUCCESS(BCryptSecretAgreement(hKey, hPeer, &hSecret, 0)))
        {
            BCryptDestroyKey(hPeer);
            throw std::runtime_error("Secret agreement failed");
        }

        DWORD cb = 0;
        BCryptDeriveKey(hSecret, BCRYPT_KDF_RAW_SECRET, nullptr, nullptr, 0, &cb, 0);

        std::vector<uint8_t> ss(cb);

        if (!NT_SUCCESS(BCryptDeriveKey(hSecret, BCRYPT_KDF_RAW_SECRET,
            nullptr, ss.data(), cb, &cb, 0)))
        {
            BCryptDestroyKey(hPeer);
            BCryptDestroySecret(hSecret);
            throw std::runtime_error("Derive key failed");
        }

        BCryptDestroyKey(hPeer);
        BCryptDestroySecret(hSecret);

        return ss;
    }

    //
    // Algorithm IDs for each TLS group
    //
    LPCWSTR KeyShare::TLSNamedGroupToBCryptAlg(TLSNamedGroup g)
    {
        switch (g)
        {
        case TLSNamedGroup::secp256r1: return BCRYPT_ECDH_P256_ALGORITHM;
        case TLSNamedGroup::secp384r1: return BCRYPT_ECDH_P384_ALGORITHM;
        case TLSNamedGroup::secp521r1: return BCRYPT_ECDH_P521_ALGORITHM;
        case TLSNamedGroup::X25519:    return BCRYPT_ECDH_X25519_ALGORITHM;
        case TLSNamedGroup::X448:      return BCRYPT_ECDH_X448_ALGORITHM;
        }
        return nullptr;
    }

    //
    // Public blob type name for export/import
    //
    LPCWSTR KeyShare::TLSNamedGroupToPublicBlobType(TLSNamedGroup g)
    {
        switch (g)
        {
        case TLSNamedGroup::secp256r1:
        case TLSNamedGroup::secp384r1:
        case TLSNamedGroup::secp521r1:
            return BCRYPT_ECCPUBLIC_BLOB;

        case TLSNamedGroup::X25519:
            return BCRYPT_ECCPUBLIC_BLOB; // X25519 uses same blob header on Windows

        case TLSNamedGroup::X448:
            return BCRYPT_ECCPUBLIC_BLOB;

        default:
            return nullptr;
        }
    }

    //
    // Key size (only used for NIST curves)
    //
    ULONG KeyShare::TLSNamedGroupToKeyBits(TLSNamedGroup g)
    {
        switch (g)
        {
        case TLSNamedGroup::secp256r1: return 256;
        case TLSNamedGroup::secp384r1: return 384;
        case TLSNamedGroup::secp521r1: return 521;

            // X25519/X448 → do not pass bit size to BCrypt
        case TLSNamedGroup::X25519:    return 0;
        case TLSNamedGroup::X448:      return 0;
        }

        return 0;
    }

    //
    // Check whether OS supports requested algorithm
    //
    bool KeyShare::SupportsAlgorithm(LPCWSTR alg)
    {
        BCRYPT_ALG_HANDLE test = nullptr;
        NTSTATUS s = BCryptOpenAlgorithmProvider(&test, alg, nullptr, 0);

        if (NT_SUCCESS(s))
            BCryptCloseAlgorithmProvider(test, 0);

        return NT_SUCCESS(s);
    }


HKDF::HKDF(LPCWSTR hashAlgName) {
        if (BCryptOpenAlgorithmProvider(&hAlg, hashAlgName, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0)
            throw std::runtime_error("Failed to open hash algorithm");

        DWORD cb = 0;
        if (BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cb, 0) != 0)
            throw std::runtime_error("Failed to get hash length");
    }

HKDF::~HKDF() {
        if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    }

    DWORD HKDF::hashLength() const { return hashLen; }

    // HKDF-Extract
    std::vector<BYTE> HKDF::Extract(const std::vector<BYTE>& salt,
        const std::vector<BYTE>& ikm)
    {
        std::vector<BYTE> prk(hashLen);

        BCRYPT_HASH_HANDLE hHmac = 0;
        BCryptCreateHash(hAlg, &hHmac, NULL, 0,
            (PUCHAR)salt.data(), salt.size(),
            0);

        BCryptHashData(hHmac, (PUCHAR)ikm.data(), ikm.size(), 0);
        BCryptFinishHash(hHmac, prk.data(), hashLen, 0);
        BCryptDestroyHash(hHmac);

        return prk;
    }

    // HKDF-Expand
    std::vector<BYTE> HKDF::Expand(const std::vector<BYTE>& prk,
        const std::vector<BYTE>& info,
        DWORD length)
    {
        std::vector<BYTE> out(length);
        std::vector<BYTE> t;
        BYTE counter = 1;
        DWORD pos = 0;

        while (pos < length)
        {
            BCRYPT_HASH_HANDLE hHmac = 0;
            BCryptCreateHash(hAlg, &hHmac, NULL, 0,
                (PUCHAR)prk.data(), prk.size(),
                0);

            if (!t.empty())
                BCryptHashData(hHmac, t.data(), t.size(), 0);

            if (!info.empty())
                BCryptHashData(hHmac, (PUCHAR)info.data(), info.size(), 0);

            BCryptHashData(hHmac, &counter, 1, 0);

            t.resize(hashLen);
            BCryptFinishHash(hHmac, t.data(), hashLen, 0);
            BCryptDestroyHash(hHmac);

            DWORD copy = min(hashLen, length - pos);
            memcpy(out.data() + pos, t.data(), copy);

            pos += copy;
            counter++;
        }

        return out;
    }

    // TLS 1.3 HKDF-Expand-Label
    std::vector<BYTE> HKDF::ExpandLabel(const std::vector<BYTE>& secret,
        const std::string& label,
        const std::vector<BYTE>& context,
        DWORD length)
    {
        // info = length | "tls13 " + label | context
        std::string fullLabel = "tls13 " + label;

        std::vector<BYTE> info;
        info.push_back((BYTE)(length >> 8));
        info.push_back((BYTE)(length & 0xFF));

        info.push_back(fullLabel.size());
        for (char c : fullLabel)
            info.push_back(c);

        info.push_back(context.size());
        info.insert(info.end(), context.begin(), context.end());

        return Expand(secret, info, length);
    }

TLS13KeySchedule::TLS13KeySchedule(LPCWSTR hashAlg)
        : hkdf(hashAlg)
    {
    }

    void TLS13KeySchedule::makeEarlySecret(const std::vector<BYTE>& psk)
    {
        std::vector<BYTE> zero(hkdf.hashLength(), 0);
        earlySecret = hkdf.Extract(zero, psk);
    }

    void TLS13KeySchedule::makeHandshakeSecret(const std::vector<BYTE>& sharedSecret)
    {
        handshakeSecret = hkdf.Extract(earlySecret, sharedSecret);
    }

    void TLS13KeySchedule::makeMasterSecret()
    {
        std::vector<BYTE> zeros(hkdf.hashLength(), 0);
        masterSecret = hkdf.Extract(handshakeSecret, zeros);
    }

    // Derive traffic secrets
    std::vector<BYTE> TLS13KeySchedule::deriveSecret(const std::vector<BYTE>& secret,
        const std::string& label,
        const uint32_t length)
    {
        return hkdf.ExpandLabel(secret, label, {}, length);
    }


TLS13TrafficKeys deriveTrafficKeys(HKDF& hkdf,
    const std::vector<BYTE>& secret,
    DWORD keyLen,
    DWORD ivLen)
{
    TLS13TrafficKeys tk;
    tk.key = hkdf.ExpandLabel(secret, "key", {}, keyLen);
    tk.iv = hkdf.ExpandLabel(secret, "iv", {}, ivLen);
    return tk;
}

//KeyShare ks(TLSNamedGroup::X25519);
//auto myKey = ks.getPublicKey();
//
//// later, after receiving server share:
//auto shared = ks.deriveSharedSecret(serverKeyShare);
//
//TLS13KeySchedule schedule(L"SHA256"); // based on cipher suite hash
//schedule.makeEarlySecret(psk_or_zeros);
//schedule.makeHandshakeSecret(shared);
//schedule.makeMasterSecret();

//auto S_hts = schedule.deriveSecret(schedule.handshakeSecret,
//    "s hs traffic",
//    transcriptHash);
//
//auto C_hts = schedule.deriveSecret(schedule.handshakeSecret,
//    "c hs traffic",
//    transcriptHash);
//
//TLS13TrafficKeys serverHtk = deriveTrafficKeys(schedule.hkdf, S_hts, 16, 12);
//TLS13TrafficKeys clientHtk = deriveTrafficKeys(schedule.hkdf, C_hts, 16, 12);


//struct TLSSecurityParameters {
//	TLSVersion version;
//	TLSCipherSuite cipherSuite;
//	//TLSCertificateType certificateType;
//	TLSSignatureScheme signatureScheme;
//	
//	uint8_t random[64];
//};