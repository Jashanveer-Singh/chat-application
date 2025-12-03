#pragma once

#include <string>
#include <vector>
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>

class CertificateHandler {
public:
	static CertificateHandler* LoadCertificateFromPEM(const std::string& pemPath);
	static CertificateHandler* LoadCertificateFromDER(const std::string& derPath);
	static CertificateHandler* LoadCertificateFromPFX(const std::string& pfxPath, const std::string& password = "");
	static CertificateHandler* LoadFromSystemStore(const std::string& certName, const std::string& storeName = "MY");
	
	static bool LoadCAFolderCertificates(const std::string& caFolderPath);
	static bool LoadCAFolderCertificates();
	
	~CertificateHandler();
	
	const std::vector<uint8_t>& GetPublicKeyBytes() const;
	const std::vector<uint8_t>& GetCertificateBytes() const;
	
	PCCERT_CONTEXT GetCertContext() const;
	HCERTSTORE GetCAStore() const;
	
	bool IsValid() const;
	
	std::string GetSubjectName() const;
	std::string GetIssuerName() const;
	std::string GetSerialNumber() const;
	std::string GetThumbprint() const;
	
	bool ValidateCertificateChain() const;
	bool VerifySignature(const std::vector<uint8_t>& data, const std::vector<uint8_t>& signature) const;
	
private:
	CertificateHandler();
	
	std::vector<uint8_t> publicKeyBytes;
	std::vector<uint8_t> certificateBytes;
	PCCERT_CONTEXT certContext;
	HCERTSTORE certStore;
	
	static HCERTSTORE caStore;
	static bool caStoreInitialized;
};
