#include "pch.h"

#include "cipher.h"
#include <stdexcept>
#include <iostream>

AEADCipher::AEADCipher(TLSCipherSuite suite,
	const std::vector<uint8_t>& key,
	const std::vector<uint8_t>& iv)
	: suite(suite), key(key), iv(iv), sequenceNumber(0), hAlgHandle(nullptr), hKey(nullptr) {
	if (iv.size() != 12) {
		std::cerr << "Warning: IV size is not 12 bytes for GCM. Initialization may fail." << std::endl;
	}

	std::cerr << "AEADCipher created with suite: " << static_cast<int>(suite) << std::endl;

	std::cerr << "Key: ";
	for (size_t i = 0; i < key.size(); ++i) {
		std::cerr << static_cast<int>(key[i]) << " ";
	}
	std::cerr << std::endl;

	std::cerr << "IV: ";
	for (size_t i = 0; i < iv.size(); ++i) {
		std::cerr << static_cast<int>(iv[i]) << " ";
	}
	std::cerr << std::endl;
}

AEADCipher* AEADCipher::Create(TLSCipherSuite suite, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv) {
	AEADCipher* cipher = new AEADCipher(suite, key, iv);
	NTSTATUS status = 0;
	DWORD cbData = 0;

	LPCWSTR algName = cipher->GetAlgorithmName();
	if (!algName || key.empty() || iv.empty()) {
		delete cipher;
		return nullptr;
	}

	if (!NT_SUCCESS(status = BCryptOpenAlgorithmProvider(
		&cipher->hAlgHandle,
		algName,
		NULL,
		0))) {
		std::cerr << "**** Error 0x" << std::hex << status << " returned by BCryptOpenAlgorithmProvider" << std::endl;
		delete cipher;
		return nullptr;
	}

	DWORD cbKeyObject = 0;
	if (!NT_SUCCESS(status = BCryptGetProperty(
		cipher->hAlgHandle,
		BCRYPT_OBJECT_LENGTH,
		(PBYTE)&cbKeyObject,
		sizeof(DWORD),
		&cbData,
		0))) {
		std::cerr << "**** Error 0x" << std::hex << status << " returned by BCryptGetProperty (OBJECT_LENGTH)" << std::endl;
		cipher->Cleanup(); delete cipher; return nullptr;
	}
	cipher->keyObjectBuffer.resize(cbKeyObject);

	if (!NT_SUCCESS(status = BCryptSetProperty(
		cipher->hAlgHandle,
		BCRYPT_CHAINING_MODE,
		(PBYTE)BCRYPT_CHAIN_MODE_GCM, // <--- Change to GCM
		sizeof(BCRYPT_CHAIN_MODE_GCM),
		0))) {
		std::cerr << "**** Error 0x" << std::hex << status << " returned by BCryptSetProperty (GCM)" << std::endl;
		cipher->Cleanup(); delete cipher; return nullptr;
	}

	if (!NT_SUCCESS(status = BCryptGenerateSymmetricKey(
		cipher->hAlgHandle,
		&cipher->hKey,
		cipher->keyObjectBuffer.data(),
		(DWORD)cipher->keyObjectBuffer.size(),
		(PUCHAR)key.data(),
		(DWORD)key.size(),
		0))) {
		std::cerr << "**** Error 0x" << std::hex << status << " returned by BCryptGenerateSymmetricKey" << std::endl;
		cipher->Cleanup(); delete cipher; return nullptr;
	}

	if (!NT_SUCCESS(status = BCryptGetProperty(
		cipher->hAlgHandle,
		BCRYPT_BLOCK_LENGTH,
		(PBYTE)&cipher->cbBlockLen,
		sizeof(DWORD),
		&cbData,
		0))) {
		std::cerr << "**** Error 0x" << std::hex << status << " returned by BCryptGetProperty (BLOCK_LENGTH)" << std::endl;
		cipher->Cleanup(); delete cipher; return nullptr;
	}

	return cipher;
}

void AEADCipher::Cleanup() {
	if (hKey) BCryptDestroyKey(hKey);
	if (hAlgHandle) BCryptCloseAlgorithmProvider(hAlgHandle, 0);
	hKey = NULL;
	hAlgHandle = NULL;
	keyObjectBuffer.clear();
}

AEADCipher::~AEADCipher() {
	Cleanup();
}

LPCWSTR AEADCipher::GetAlgorithmName() const {
	switch (suite) {
		case TLSCipherSuite::TLS_AES_128_GCM_SHA256:
		case TLSCipherSuite::TLS_AES_256_GCM_SHA384:
			return BCRYPT_AES_ALGORITHM;
		case TLSCipherSuite::TLS_CHACHA20_POLY1305_SHA256:
			return L"ChaCha20-Poly1305";
		default:
			return nullptr;
	}
}

//std::vector<uint8_t> AEADCipher::Encrypt(const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& aad) {
//	if (!hKey) return {};
//	
//	std::cerr << "aad: ";
//	for (size_t i = 0; i < aad.size(); ++i) {
//		std::cerr << static_cast<int>(aad[i]) << " ";
//	}
//	std::cerr << std::endl;
//
//	std::cerr << "Original IV: ";
//	for (size_t i = 0; i < iv.size(); ++i) {
//		std::cerr << (iv[i]) << " ";
//	}
//	std::cerr << std::endl;
//
//	std::vector<uint8_t> workingIV = iv;
//	std::cerr << "modified IV: ";
//	for (size_t i = 0; i < 8; ++i) {
//		workingIV[i + iv.size() - 8] ^= (uint8_t)((sequenceNumber >> (56 - i * 8)) & 0xFF);
//		std::cerr << workingIV[i + iv.size() - 8] << ", ";
//	}
//	std::cerr << std::dec << std::endl;
//	sequenceNumber++;
//	DWORD bytesDone = 0;
//	BCRYPT_AUTH_TAG_LENGTHS_STRUCT authTagLengths;
//	NTSTATUS status = BCryptGetProperty(hAlgHandle, BCRYPT_AUTH_TAG_LENGTH, (BYTE*)&authTagLengths, sizeof(authTagLengths), &bytesDone, 0);
//	if (status != 0) {
//		std::cerr << "encrypt failed at line: " << __LINE__ << " , error code: " << std::showbase << std::hex << status << std::noshowbase << std::dec;
//		return {};
//	}
//
//	std::vector<uint8_t> authTag( authTagLengths.dwMaxLength );
//
//	BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
//	BCRYPT_INIT_AUTH_MODE_INFO(authInfo);
//	authInfo.pbNonce = workingIV.data();
//	authInfo.cbNonce = workingIV.size();
//	authInfo.pbAuthData = (PUCHAR)aad.data();
//	authInfo.cbAuthData = aad.size();
//	authInfo.cbTag = authTag.size();
//	authInfo.pbTag = &authTag[0];
//	
//	DWORD cipherLen = 0;
//	status = BCryptEncrypt(hKey, const_cast<PUCHAR>(plaintext.data()), plaintext.size(),
//		&authInfo, nullptr, 0, nullptr, 0, &cipherLen, 0);
//	if ( status != 0) {
//		std::cerr << "encrypt failed at line: " << __LINE__ << " , error code: " << std::showbase << std::hex << status << std::noshowbase << std::dec;
//
//		return {};
//	}
//	
//	std::vector<uint8_t> ciphertext(plaintext.size() + 16);
//	authInfo.pbTag = ciphertext.data() + cipherLen;
//	
//	status = BCryptEncrypt(hKey, (PUCHAR)plaintext.data(), plaintext.size(),
//		&authInfo, nullptr, 0, ciphertext.data(), cipherLen, &cipherLen, 0);
//	if (status != 0) {
//		std::cerr << "encrypt failed at line: " << __LINE__ << " , error code: " << std::showbase << std::hex << status << std::noshowbase << std::dec;
//		return {};
//	}
//	std::cerr << "Authentication tag: ";
//	for (size_t i = cipherLen; i < ciphertext.size(); ++i) {
//		std::cerr << static_cast<int>(ciphertext[i]) << " ";
//	}
//	std::cerr << std::endl;
//	ciphertext.resize(cipherLen + 16);
//	std::cerr << "Ciphertext: ";
//	for (auto byte : ciphertext) std::cerr << std::hex << (int)byte << " ";
//	std::cerr << std::dec << std::endl;
//
//	return ciphertext;
//}

std::vector<uint8_t> AEADCipher::Encrypt(const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& aad) {

	if (!hKey || iv.size() != 12) return {};

	std::vector<uint8_t> workingIV = iv;
	for (size_t i = 0; i < 8; ++i) {
		uint8_t seq_byte = (uint8_t)((sequenceNumber >> (56 - i * 8)) & 0xFF);
		workingIV[i + 4] ^= seq_byte;
	}

	DWORD cbPlainText = (DWORD)plaintext.size();
	DWORD cbCipherText = 0;
	NTSTATUS status = 0;

	if (!NT_SUCCESS(status = BCryptEncrypt(
		hKey,
		(PUCHAR)plaintext.data(),
		cbPlainText,
		NULL,
		NULL, 
		0,
		NULL,
		0,
		&cbCipherText,
		0))) // <--- IMPORTANT: NO BCRYPT_BLOCK_PADDING for GCM
	{
		std::cerr << "**** Error 0x" << std::hex << status << " returned by BCryptEncrypt (Size Query)" << std::endl;
		return {};
	}

	size_t totalBufferSize = cbCipherText + TAG_SIZE;
	std::vector<uint8_t> ciphertext(totalBufferSize);

	PUCHAR pCiphertext = ciphertext.data();
	PUCHAR pTag = ciphertext.data() + cbCipherText;

	BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
	BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

	authInfo.pbNonce = workingIV.data();
	authInfo.cbNonce = workingIV.size();
	authInfo.pbAuthData = (PUCHAR)aad.data();
	authInfo.cbAuthData = aad.size();
	authInfo.cbTag = TAG_SIZE;
	authInfo.pbTag = pTag;

	DWORD cbData = 0;

	if (!NT_SUCCESS(status = BCryptEncrypt(
		hKey,
		(PUCHAR)plaintext.data(),
		cbPlainText,
		&authInfo,
		NULL,
		0,
		pCiphertext,
		cbCipherText,
		&cbData,
		0)))
	{
		std::cerr << "**** Error 0x" << std::hex << status << " returned by BCryptEncrypt (Encryption)" << std::endl;
		return {};
	}

	if (cbData != cbPlainText) {
		std::cerr << "Encryption failed: Ciphertext length mismatch." << std::endl;
		return {};
	}

	sequenceNumber++;

	std::cerr << "ciphertext: ";
	for (auto ch: ciphertext) {
		std::cerr << ch << ", ";
	}
	std::cerr << std::endl;

	return ciphertext;
}

std::vector<uint8_t> AEADCipher::Decrypt(const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& aad) {
	std::cerr << "ciphertext: ";
	for (auto ch : ciphertext) {
		std::cerr << ch << ", ";
	}
	std::cerr << std::endl;

	if (!hKey || iv.size() != 12 || ciphertext.size() < TAG_SIZE) {
		std::cerr << "Error: Invalid state or ciphertext size." << std::endl;
		return {};
	}

	std::vector<uint8_t> workingIV = iv;
	for (size_t i = 0; i < 8; ++i) {
		uint8_t seq_byte = (uint8_t)((sequenceNumber >> (56 - i * 8)) & 0xFF);
		workingIV[i + 4] ^= seq_byte;
	}

	DWORD cbCipherLength = (DWORD)ciphertext.size() - TAG_SIZE;
	PUCHAR pCiphertext = (PUCHAR)ciphertext.data();
	PUCHAR pTag = (PUCHAR)ciphertext.data() + cbCipherLength;

	BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO authInfo;
	BCRYPT_INIT_AUTH_MODE_INFO(authInfo);

	authInfo.pbNonce = workingIV.data();
	authInfo.cbNonce = workingIV.size();
	authInfo.pbAuthData = (PUCHAR)aad.data();
	authInfo.cbAuthData = aad.size();
	authInfo.cbTag = TAG_SIZE;
	authInfo.pbTag = pTag;

	DWORD cbPlainText = 0;
	NTSTATUS status = 0;

	if (!NT_SUCCESS(status = BCryptDecrypt(
		hKey,
		pCiphertext,
		cbCipherLength,
		&authInfo,
		NULL,
		0,
		NULL,
		0,
		&cbPlainText,
		0)))
	{
		std::cerr << "**** Error 0x" << std::hex << status << " returned by BCryptDecrypt (Size Query / AUTH FAILURE)" << std::dec << std::endl;
		return {};
	}

	std::vector<uint8_t> plaintext(cbPlainText);
	DWORD cbData = 0;

	if (!NT_SUCCESS(status = BCryptDecrypt(
		hKey,
		pCiphertext,
		cbCipherLength,
		&authInfo,
		NULL,
		0,
		plaintext.data(),
		(DWORD)plaintext.size(),
		&cbData,
		0)))
	{
		std::cerr << "**** Error 0x" << std::hex << status << " returned by BCryptDecrypt (Decryption / AUTH FAILURE)" << std::dec << std::endl;
		return {};
	}

	if (cbData != cbPlainText) {
		std::cerr << "Decryption failed: Plaintext length mismatch." << std::endl;
		return {};
	}

	sequenceNumber++;
	plaintext.resize(cbData);
	return plaintext;
}


void AEADCipher::SetIV(const std::vector<uint8_t>& newIV) {
	iv = newIV;
	sequenceNumber = 0;
}

HashAlgorithm::HashAlgorithm(TLSCipherSuite suite) : hAlg(nullptr), hashLength(0) {}
HashAlgorithm* HashAlgorithm::Create(TLSCipherSuite suite) {
	HashAlgorithm* hashAlg = new HashAlgorithm(suite);
	LPCWSTR algName = hashAlg->GetAlgorithmName();
	if (!algName) {
		delete hashAlg;
		return nullptr;
	}
	
	if (BCryptOpenAlgorithmProvider(&hashAlg->hAlg, algName, nullptr, 0) != 0) {
		delete hashAlg;
		return nullptr;
	}
	
	DWORD cbHashLen = 0;
	if (BCryptGetProperty(hashAlg->hAlg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashAlg->hashLength, sizeof(hashLength), &cbHashLen, 0) != 0) {
		BCryptCloseAlgorithmProvider(hashAlg->hAlg, 0);
			delete hashAlg;
			return nullptr;
	}
	return hashAlg;
}

HashAlgorithm::~HashAlgorithm() {
	if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
}

LPCWSTR HashAlgorithm::GetAlgorithmName() const {
	return BCRYPT_SHA256_ALGORITHM;
}

std::vector<uint8_t> HashAlgorithm::Hash(const std::vector<uint8_t>& data) {
	BCRYPT_HASH_HANDLE hHash = nullptr;
	
	if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) != 0) {
		return {};
	}
	
	if (BCryptHashData(hHash, (PUCHAR)data.data(), data.size(), 0) != 0) {
		BCryptDestroyHash(hHash);
		return {};
	}
	
	std::vector<uint8_t> hashResult(hashLength);
	if (BCryptFinishHash(hHash, hashResult.data(), hashLength, 0) != 0) {
		BCryptDestroyHash(hHash);
		return {};
	}
	
	BCryptDestroyHash(hHash);
	return hashResult;
}

std::vector<uint8_t> HashAlgorithm::HMAC(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data) {
	BCRYPT_HASH_HANDLE hHash = nullptr;
	
	if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, (PUCHAR)key.data(), key.size(), BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) {
		return {};
	}
	
	if (BCryptHashData(hHash, (PUCHAR)data.data(), data.size(), 0) != 0) {
		BCryptDestroyHash(hHash);
		return {};
	}
	
	std::vector<uint8_t> hmacResult(hashLength);
	if (BCryptFinishHash(hHash, hmacResult.data(), hashLength, 0) != 0) {
		BCryptDestroyHash(hHash);
		return {};
	}
	
	BCryptDestroyHash(hHash);
	return hmacResult;
}

uint32_t HashAlgorithm::GetHashLength() const {
	return hashLength;
}
