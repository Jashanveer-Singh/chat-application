#pragma once

#include <vector>
#include <Windows.h>
#include <bcrypt.h>
#include <stdexcept>
#pragma comment(lib, "bcrypt.lib")

#include <ncrypt.h>
#pragma comment(lib, "ncrypt.lib")

#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)

#ifndef BCRYPT_ECDH_X25519_ALGORITHM
#define BCRYPT_ECDH_X25519_ALGORITHM L"X25519"
#endif

#ifndef BCRYPT_ECDH_X448_ALGORITHM
#define BCRYPT_ECDH_X448_ALGORITHM   L"X448"
#endif


#include "enums.h"
	
inline LPCWSTR TLSNamedGroupToBCryptAlg(TLSNamedGroup g)
{
    switch (g)
    {
    case TLSNamedGroup::secp256r1:
        return BCRYPT_ECDH_P256_ALGORITHM;
    case TLSNamedGroup::secp384r1:
        return BCRYPT_ECDH_P384_ALGORITHM;
    case TLSNamedGroup::secp521r1:
        return BCRYPT_ECDH_P521_ALGORITHM;
    case TLSNamedGroup::X25519:
        return BCRYPT_ECDH_X25519_ALGORITHM;  // Windows 10+ only
    case TLSNamedGroup::X448:
        return BCRYPT_ECDH_X448_ALGORITHM;
    default:
        return nullptr;
    }
}

inline LPCWSTR TLSNamedGroupToCNGAlg(TLSNamedGroup group) {
	switch (group) {
	case TLSNamedGroup::secp256r1: return NCRYPT_ECDH_P256_ALGORITHM;
	case TLSNamedGroup::secp384r1: return NCRYPT_ECDH_P384_ALGORITHM;
	case TLSNamedGroup::secp521r1: return NCRYPT_ECDH_P521_ALGORITHM;
	case TLSNamedGroup::X25519:     return L"X25519"; // CNG supports X25519
	case TLSNamedGroup::X448:       return L"X448";   // CNG supports X448
	default: return nullptr;
	}
}
inline LPCWSTR TLSNamedGroupToBlobType(TLSNamedGroup group) {
    switch (group) {
    case TLSNamedGroup::secp256r1: 
        [[fallthrough]];
    case TLSNamedGroup::secp384r1: 
        [[fallthrough]];
    case TLSNamedGroup::secp521r1:
        return BCRYPT_ECCPUBLIC_BLOB;
    case TLSNamedGroup::X25519:
		[[fallthrough]];
    case TLSNamedGroup::X448:       
        return BCRYPT_PUBLIC_KEY_BLOB;
    default: return nullptr;
    }
}
inline LPCWSTR TLSSignatureSchemeToCngAlg(TLSSignatureScheme scheme)
{
    switch (scheme)
    {
    case TLSSignatureScheme::RSA_PSS_RSAE_SHA256:
    case TLSSignatureScheme::RSA_PSS_RSAE_SHA384:
    case TLSSignatureScheme::RSA_PSS_RSAE_SHA512:
        return BCRYPT_RSA_ALGORITHM;

    case TLSSignatureScheme::RSA_PKCS1_SHA256:
    case TLSSignatureScheme::RSA_PKCS1_SHA384:
    case TLSSignatureScheme::RSA_PKCS1_SHA512:
        return BCRYPT_RSA_ALGORITHM;

    case TLSSignatureScheme::ECDSA_SECP256R1_SHA256:
    case TLSSignatureScheme::ECDSA_SECP384R1_SHA384:
    case TLSSignatureScheme::ECDSA_SECP521R1_SHA512:
        return BCRYPT_ECDSA_ALGORITHM;

    case TLSSignatureScheme::ED25519:
        return L"ED25519";

    case TLSSignatureScheme::ED448:
        return L"ED448";

    default:
        return nullptr;
    }
}

class KeyShare
{
private:
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_KEY_HANDLE hKey = nullptr;
    TLSNamedGroup group;

public:

    KeyShare(TLSNamedGroup g);

    ~KeyShare();

    //
    // Export public key (for ClientHello KeyShare entry)
    //
    std::vector<uint8_t> getPublicKey();

    //
    // Compute shared secret (ECDH)
    //
    std::vector<uint8_t> deriveSharedSecret(const std::vector<uint8_t>& peerPub);

private:

    //
    // Algorithm IDs for each TLS group
    //
    static LPCWSTR TLSNamedGroupToBCryptAlg(TLSNamedGroup g);

    //
    // Public blob type name for export/import
    //
    static LPCWSTR TLSNamedGroupToPublicBlobType(TLSNamedGroup g);

    //
    // Key size (only used for NIST curves)
    //
    static ULONG TLSNamedGroupToKeyBits(TLSNamedGroup g);

    //
    // Check whether OS supports requested algorithm
    //
    bool SupportsAlgorithm(LPCWSTR alg);
};
//class KeyShare {
//private:
//    NCRYPT_PROV_HANDLE hProv = 0;
//    NCRYPT_KEY_HANDLE hKey = 0;
//
//    LPCWSTR alg;      // CNG algorithm name (e.g., "ECDH_P256")
//    LPCWSTR blobType; // blob type (e.g., "ECCPUBLICBLOB")
//
//public:
//    KeyShare(TLSNamedGroup group)
//        : group(group), hAlg(nullptr), hKey(nullptr)
//    {
//        LPCWSTR algId = TLSNamedGroupToBCryptAlg(group);
//        if (!algId)
//            throw std::runtime_error("Unsupported group");
//
//        // Detect availability (important for X25519/X448)
//        if (!SupportsAlgorithm(algId))
//            throw std::runtime_error("Algorithm not supported by this Windows version");
//
//        if (BCryptOpenAlgorithmProvider(&hAlg, algId, nullptr, 0) != 0)
//            throw std::runtime_error("BCryptOpenAlgorithmProvider failed");
//
//        ULONG keyBits = TLSNamedGroupToKeyBits(group);
//
//        if (BCryptGenerateKeyPair(hAlg, &hKey, keyBits, 0) != 0)
//        {
//            BCryptCloseAlgorithmProvider(hAlg, 0);
//            throw std::runtime_error("BCryptGenerateKeyPair failed");
//        }
//
//        if (BCryptFinalizeKeyPair(hKey, 0) != 0)
//        {
//            BCryptDestroyKey(hKey);
//            BCryptCloseAlgorithmProvider(hAlg, 0);
//            throw std::runtime_error("BCryptFinalizeKeyPair failed");
//        }
//    }
//
//
//    KeyShare(TLSNamedGroup g)
//        : alg(TLSNamedGroupToCNGAlg(g)),
//        blobType(TLSNamedGroupToBlobType(g))
//    {
//        if (!alg || !blobType)
//            throw std::runtime_error("Unsupported group");
//
//        if (NCryptOpenStorageProvider(&hProv, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS)
//            throw std::runtime_error("Open KSP failed");
//
//        if (NCryptCreatePersistedKey(hProv, &hKey, alg, nullptr, 0, 0) != ERROR_SUCCESS)
//            throw std::runtime_error("Create key failed");
//
//        if (NCryptFinalizeKey(hKey, 0) != ERROR_SUCCESS)
//            throw std::runtime_error("Finalize key failed");
//    }
//
//    ~KeyShare() {
//        if (hKey) NCryptFreeObject(hKey);
//        if (hProv) NCryptFreeObject(hProv);
//    }
//
//    std::vector<BYTE> getPublicKey() {
//        DWORD cb = 0;
//        if (NCryptExportKey(hKey, 0, blobType, NULL, NULL, 0, &cb, 0) != ERROR_SUCCESS)
//            throw std::runtime_error("Export size failed");
//
//        std::vector<BYTE> out(cb);
//
//        if (NCryptExportKey(hKey, 0, blobType, NULL, out.data(), cb, &cb, 0) != ERROR_SUCCESS)
//            throw std::runtime_error("Export failed");
//
//        return out;
//    }
//
//    std::vector<BYTE> deriveSharedSecret(const std::vector<BYTE>& peerPubKey) {
//        NCRYPT_KEY_HANDLE hPeerKey = 0;
//
//        if (NCryptImportKey(hProv, 0, blobType, NULL, &hPeerKey,
//            (PBYTE)peerPubKey.data(), (DWORD)peerPubKey.size(), 0) != ERROR_SUCCESS)
//            throw std::runtime_error("Import peer key failed");
//
//        NCRYPT_SECRET_HANDLE hSecret = 0;
//
//        if (NCryptSecretAgreement(hKey, hPeerKey, &hSecret, 0) != ERROR_SUCCESS) {
//            NCryptFreeObject(hPeerKey);
//            throw std::runtime_error("Secret agreement failed");
//        }
//
//        DWORD cbSecret = 0;
//        NCryptDeriveKey(hSecret, BCRYPT_KDF_RAW_SECRET, NULL, NULL, 0, &cbSecret, 0);
//
//        std::vector<BYTE> shared(cbSecret);
//
//        NCryptDeriveKey(hSecret, BCRYPT_KDF_RAW_SECRET, NULL,
//            shared.data(), cbSecret, &cbSecret, 0);
//
//        NCryptFreeObject(hPeerKey);
//        NCryptFreeObject(hSecret);
//
//        return shared;
//    }
//};

class HKDF {
private:
    BCRYPT_ALG_HANDLE hAlg;
    DWORD hashLen;

public:
    HKDF(LPCWSTR hashAlgName);

    ~HKDF();

    DWORD hashLength() const;

    // HKDF-Extract
    std::vector<BYTE> Extract(const std::vector<BYTE>& salt,
        const std::vector<BYTE>& ikm)
        ;

    // HKDF-Expand
    std::vector<BYTE> Expand(const std::vector<BYTE>& prk,
        const std::vector<BYTE>& info,
        DWORD length)
        ;

    // TLS 1.3 HKDF-Expand-Label
    std::vector<BYTE> ExpandLabel(const std::vector<BYTE>& secret,
        const std::string& label,
        const std::vector<BYTE>& context,
        DWORD length);
};

class TLS13KeySchedule {
private:
    HKDF hkdf;

public:
    std::vector<BYTE> earlySecret;
    std::vector<BYTE> handshakeSecret;
    std::vector<BYTE> masterSecret;

    TLS13KeySchedule(LPCWSTR hashAlg);

    void makeEarlySecret(const std::vector<BYTE>& psk);

    void makeHandshakeSecret(const std::vector<BYTE>& sharedSecret);

    void makeMasterSecret();

    // Derive traffic secrets
    std::vector<BYTE> deriveSecret(const std::vector<BYTE>& secret,
        const std::string& label,
        const uint32_t length);
};

struct TLS13TrafficKeys {
    std::vector<BYTE> key;
    std::vector<BYTE> iv;
};

TLS13TrafficKeys deriveTrafficKeys(HKDF& hkdf,
    const std::vector<BYTE>& secret,
    DWORD keyLen,
    DWORD ivLen);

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