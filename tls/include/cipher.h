#pragma once

#include <vector>
#include <cstdint>
#include <windows.h>
#include <Bcrypt.h>
#include "enums.h"

#pragma comment(lib, "bcrypt.lib")
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#define TAG_SIZE 16

class AEADCipher {
	AEADCipher(TLSCipherSuite suite, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv);
public:
	static AEADCipher* Create(TLSCipherSuite suite, const std::vector<uint8_t>& key, const std::vector<uint8_t>& iv);
	~AEADCipher();
	
	std::vector<uint8_t> Encrypt(const std::vector<uint8_t>& plaintext, const std::vector<uint8_t>& aad);
	std::vector<uint8_t> Decrypt(const std::vector<uint8_t>& ciphertext, const std::vector<uint8_t>& aad);
	
	void SetIV(const std::vector<uint8_t>& newIV);
	
private:
	TLSCipherSuite suite;
	std::vector<uint8_t> key;
	std::vector<uint8_t> iv;
	uint64_t sequenceNumber;
	
	BCRYPT_ALG_HANDLE hAlgHandle;
	BCRYPT_KEY_HANDLE hKey;
	std::vector<uint8_t> keyObjectBuffer; // Key object buffer
	DWORD cbBlockLen;
	
	LPCWSTR GetAlgorithmName() const;
	void Cleanup();
};

class HashAlgorithm {
	HashAlgorithm(TLSCipherSuite suite);
public:
	static HashAlgorithm* Create(TLSCipherSuite suite);
	~HashAlgorithm();
	
	std::vector<uint8_t> Hash(const std::vector<uint8_t>& data);
	std::vector<uint8_t> HMAC(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data);
	
	uint32_t GetHashLength() const;
	
private:
	BCRYPT_ALG_HANDLE hAlg;
	uint32_t hashLength;
	
	LPCWSTR GetAlgorithmName() const;
};
