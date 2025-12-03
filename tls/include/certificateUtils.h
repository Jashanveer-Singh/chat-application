#pragma once

#include <string>
#include <vector>
#include <windows.h>
#include <wincrypt.h>
#include <cryptuiapi.h>

class CertificateValidator {
public:
	static bool ValidateCertificateChainEx(PCCERT_CONTEXT certContext, 
		const std::string& hostName = "");
	
	static bool VerifyCertificateExpiration(PCCERT_CONTEXT certContext);
	
	static bool VerifyHostName(PCCERT_CONTEXT certContext, const std::string& hostName);
	
	static std::string GetErrorDescription(DWORD errorCode);
	
	static bool ValidateKeyUsage(PCCERT_CONTEXT certContext, DWORD requiredKeyUsage);
	
	static std::vector<std::string> GetSubjectAlternativeNames(PCCERT_CONTEXT certContext);
	
	static bool IsSelfSigned(PCCERT_CONTEXT certContext);
	
	static std::string GetKeyAlgorithm(PCCERT_CONTEXT certContext);
	
	static std::string GetSignatureAlgorithm(PCCERT_CONTEXT certContext);
	
	static int GetKeyLength(PCCERT_CONTEXT certContext);
};

class CertificateBuilder {
public:
	static bool CreateSelfSignedCertificate(
		const std::string& subjectName,
		const std::string& outputPath,
		int validityDays = 365,
		int keySize = 2048);
	
	static bool ExportCertificateToPEM(
		PCCERT_CONTEXT certContext,
		const std::string& outputPath,
		bool includePrivateKey = false);
	
	static bool ExportCertificateToDER(
		PCCERT_CONTEXT certContext,
		const std::string& outputPath);
	
	static bool ExportCertificateToPFX(
		PCCERT_CONTEXT certContext,
		HCRYPTKEY privKey,
		const std::string& outputPath,
		const std::string& password = "");
};

class CertificateStore {
public:
	static std::vector<std::string> EnumerateCertificatesInStore(const std::string& storeName);
	
	static bool InstallCertificateInStore(
		const std::vector<uint8_t>& certData,
		const std::string& storeName);
	
	static bool RemoveCertificateFromStore(
		const std::string& thumbprint,
		const std::string& storeName);
	
	static std::string GetStoreDisplayName(const std::string& storeName);
	
	static bool BackupStore(const std::string& storeName, const std::string& backupPath);
	
	static bool RestoreStore(const std::string& storeName, const std::string& backupPath);
};
