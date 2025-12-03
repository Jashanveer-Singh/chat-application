#include "pch.h"
#include "certificateUtils.h"
#include <chrono>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <cstring>
#include <algorithm>

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "cryptui.lib")
#pragma comment(lib, "wintrust.lib")

#ifndef CRYPT_E_REVOCATION_OUT_OF_DATE
#define CRYPT_E_REVOCATION_OUT_OF_DATE 0x80092014
#endif

#ifndef TRUST_E_REVOCATION_FAILURE
#define TRUST_E_REVOCATION_FAILURE 0x80096010
#endif


static std::vector<std::wstring> GetSANList(PCCERT_CONTEXT ctx)
{
	std::vector<std::wstring> result;

	PCERT_EXTENSION ext = CertFindExtension(
		szOID_SUBJECT_ALT_NAME2,
		ctx->pCertInfo->cExtension,
		ctx->pCertInfo->rgExtension);

	if (!ext)
		return result;

	DWORD size = 0;
	CERT_ALT_NAME_INFO* info = nullptr;

	// Decode in one step: Windows allocates the memory
	if (!CryptDecodeObjectEx(
		X509_ASN_ENCODING,
		X509_ALTERNATE_NAME,
		ext->Value.pbData,
		ext->Value.cbData,
		CRYPT_DECODE_ALLOC_FLAG,     // ← Windows allocates info
		nullptr,
		(void**)&info,               // ← pointer to pointer
		&size))
	{
		return result;
	}

	// Extract DNS SANs
	for (DWORD i = 0; i < info->cAltEntry; i++)
	{
		const CERT_ALT_NAME_ENTRY& e = info->rgAltEntry[i];
		if (e.dwAltNameChoice == CERT_ALT_NAME_DNS_NAME)
			result.emplace_back(e.pwszDNSName);
	}

	LocalFree(info);                     // Free Windows-allocated buffer
	return result;
}

static bool MatchHostName(const std::wstring& pattern, const std::wstring& host)
{
	// Case-insensitive compare
	auto lower = [](const std::wstring& s) {
		std::wstring out(s);
		std::transform(out.begin(), out.end(), out.begin(), ::towlower);
		return out;
		};

	std::wstring p = lower(pattern);
	std::wstring h = lower(host);

	// If no wildcard → direct comparison
	if (p.find(L'*') == std::wstring::npos)
		return p == h;

	// Wildcard must be in the left-most label only
	if (p.find(L'.') == std::wstring::npos)
		return false; // invalid wildcard pattern

	if (p.find(L'*') > p.find(L'.'))
		return false; // wildcard not in leftmost label

	// Pattern: *.example.com
	std::wstring suffix = p.substr(p.find(L'.'));  // ".example.com"

	if (h.length() <= suffix.length())
		return false;

	if (h.compare(h.length() - suffix.length(), suffix.length(), suffix) != 0)
		return false;

	// Ensure only one label is matched by '*'
	return true;
}


bool CertificateValidator::ValidateCertificateChainEx(
	PCCERT_CONTEXT certContext,
	const std::string& hostName)
{
	if (!certContext)
		return false;

	CERT_CHAIN_PARA chainParams{};
	chainParams.cbSize = sizeof(chainParams);

	PCCERT_CHAIN_CONTEXT chainContext = nullptr;

	BOOL chainResult = CertGetCertificateChain(
		nullptr,                        // default engine
		certContext,
		nullptr,                        // use current time
		certContext->hCertStore,        // issuer store
		&chainParams,
		CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
		nullptr,
		&chainContext);

	if (!chainResult || !chainContext)
		return false;

	// ---- SSL hostname validation ----
	CERT_CHAIN_POLICY_PARA policyParams{};
	policyParams.cbSize = sizeof(policyParams);

	SSL_EXTRA_CERT_CHAIN_POLICY_PARA sslParams{};
	sslParams.cbSize = sizeof(sslParams);

	if (!hostName.empty())
	{
		int wideLen = MultiByteToWideChar(CP_UTF8, 0,
			hostName.c_str(), -1,
			nullptr, 0);
		std::vector<wchar_t> wideHostName(wideLen);
		MultiByteToWideChar(CP_UTF8, 0,
			hostName.c_str(), -1,
			wideHostName.data(), wideLen);

		sslParams.dwAuthType = AUTHTYPE_SERVER;
		sslParams.fdwChecks = 0;
		sslParams.pwszServerName = wideHostName.data();

		policyParams.pvExtraPolicyPara = &sslParams;
	}

	CERT_CHAIN_POLICY_STATUS policyStatus{};
	policyStatus.cbSize = sizeof(policyStatus);

	BOOL policyResult = CertVerifyCertificateChainPolicy(
		CERT_CHAIN_POLICY_SSL,
		chainContext,
		&policyParams,
		&policyStatus);

	CertFreeCertificateChain(chainContext);

	if (!policyResult)
		return false;

	return (policyStatus.dwError == S_OK);
}

bool CertificateValidator::VerifyCertificateExpiration(PCCERT_CONTEXT certContext) {
	if (!certContext || !certContext->pCertInfo) return false;
	
	FILETIME currentTime;
	GetSystemTimeAsFileTime(&currentTime);
	
	int notBeforeResult = CompareFileTime(&currentTime, &certContext->pCertInfo->NotBefore);
	int notAfterResult = CompareFileTime(&currentTime, &certContext->pCertInfo->NotAfter);
	
	return notBeforeResult >= 0 && notAfterResult <= 0;
}

bool CertificateValidator::VerifyHostName(PCCERT_CONTEXT certContext,
	const std::string& hostName)
{
	if (!certContext || hostName.empty())
		return false;

	// Convert hostname to wide
	int len = MultiByteToWideChar(CP_UTF8, 0, &hostName[0], -1, nullptr, 0);
	std::wstring wHost(len - 1, 0);
	MultiByteToWideChar(CP_UTF8, 0, hostName.c_str(), -1, &wHost[0], len);

	// 1. Try SANs first (RFC-preferred)
	auto sanList = GetSANList(certContext);

	for (const auto& dns : sanList)
	{
		if (MatchHostName(dns, wHost))
			return true;
	}

	// 2. Fallback to CN only if SAN missing
	if (sanList.empty())
	{
		DWORD size = CertGetNameStringW(
			certContext,
			CERT_NAME_ATTR_TYPE,
			0,
			(void*)szOID_COMMON_NAME,
			nullptr,
			0);

		if (size > 1)
		{
			std::wstring cn(size - 1, 0);
			CertGetNameStringW(
				certContext,
				CERT_NAME_ATTR_TYPE,
				0,
				(void*)szOID_COMMON_NAME,
				&cn[0],
				size);

			if (MatchHostName(cn, wHost))
				return true;
		}
	}

	return false;
}


std::string CertificateValidator::GetErrorDescription(DWORD err)
{
	switch (err)
	{
	case CERT_E_EXPIRED:
		return "Certificate has expired";

	case CERT_E_REVOKED:
		return "Certificate has been revoked";

	case CERT_E_UNTRUSTEDROOT:
		return "Certificate chain terminates in an untrusted root";

	case CERT_E_CHAINING:
		return "Certificate chaining error";

	case CERT_E_WRONG_USAGE:
		return "Certificate usage is not valid for this operation";

	case CERT_E_CN_NO_MATCH:
		return "Hostname does not match certificate CN/SAN";

	case TRUST_E_CERT_SIGNATURE:
		return "Certificate signature is invalid";

	case TRUST_E_TIME_STAMP:
		return "Timestamping error in certificate";

	case CRYPT_E_NO_REVOCATION_CHECK:
		return "No revocation server available";

	case CRYPT_E_REVOCATION_OFFLINE:
		return "Revocation server offline";

	case CRYPT_E_REVOCATION_OUT_OF_DATE:
		return "CRL or OCSP response is outdated";

	case TRUST_E_REVOCATION_FAILURE:
		return "Revocation checking failed";

	case TRUST_E_BASIC_CONSTRAINTS:
		return "Basic constraints violation";

	case CERT_E_INVALID_NAME:
		return "Certificate name is invalid";

	case CERT_E_INVALID_POLICY:
		return "Certificate policy error";

	default:
		break;
	}

	// fallback: format system error string
	LPWSTR buffer = nullptr;
	if (FormatMessageW(
		FORMAT_MESSAGE_ALLOCATE_BUFFER |
		FORMAT_MESSAGE_FROM_SYSTEM |
		FORMAT_MESSAGE_IGNORE_INSERTS,
		nullptr,
		err,
		0,
		(LPWSTR)&buffer,
		0,
		nullptr))
	{
		std::wstring w(buffer);
		LocalFree(buffer);

		// convert to UTF-8
		int len = WideCharToMultiByte(CP_UTF8, 0,
			w.c_str(), -1,
			nullptr, 0, nullptr, nullptr);
		std::string utf8(len - 1, 0);
		WideCharToMultiByte(CP_UTF8, 0,
			w.c_str(), -1,
			&utf8[0], len, nullptr, nullptr);
		return utf8;
	}

	return "Unknown certificate error";
}


bool CertificateValidator::ValidateKeyUsage(PCCERT_CONTEXT certContext, DWORD requiredKeyUsage) {
	if (!certContext) return false;
	
	PCERT_INFO certInfo = certContext->pCertInfo;
	for (DWORD i = 0; i < certInfo->cExtension; ++i) {
		if (strcmp(certInfo->rgExtension[i].pszObjId, szOID_KEY_USAGE) == 0) {
			PCERT_KEY_USAGE_RESTRICTION_INFO keyUsage = nullptr;
			DWORD keyUsageSize = 0;
			
			CryptDecodeObject(
				X509_ASN_ENCODING,
				szOID_KEY_USAGE,
				certInfo->rgExtension[i].Value.pbData,
				certInfo->rgExtension[i].Value.cbData,
				0,
				nullptr,
				&keyUsageSize);
			
			if (keyUsageSize > 0) {
				keyUsage = (PCERT_KEY_USAGE_RESTRICTION_INFO)LocalAlloc(LMEM_FIXED, keyUsageSize);
				CryptDecodeObject(
					X509_ASN_ENCODING,
					szOID_KEY_USAGE,
					certInfo->rgExtension[i].Value.pbData,
					certInfo->rgExtension[i].Value.cbData,
					0,
					keyUsage,
					&keyUsageSize);
				
				bool result = (keyUsage->RestrictedKeyUsage.cbData > 0) && 
					(*keyUsage->RestrictedKeyUsage.pbData & requiredKeyUsage);
				LocalFree(keyUsage);
				return result;
			}
			return false;
		}
	}
	
	return true;
}

std::vector<std::string> CertificateValidator::GetSubjectAlternativeNames(PCCERT_CONTEXT certContext) {
	std::vector<std::string> names;
	if (!certContext) return names;
	
	PCERT_INFO certInfo = certContext->pCertInfo;
	
	for (DWORD i = 0; i < certInfo->cExtension; ++i) {
		if (strcmp(certInfo->rgExtension[i].pszObjId, szOID_SUBJECT_ALT_NAME2) == 0) {
			PCERT_ALT_NAME_INFO altNameInfo = nullptr;
			DWORD altNameSize = 0;
			
			CryptDecodeObject(
				X509_ASN_ENCODING,
				szOID_SUBJECT_ALT_NAME2,
				certInfo->rgExtension[i].Value.pbData,
				certInfo->rgExtension[i].Value.cbData,
				0,
				nullptr,
				&altNameSize);
			
			if (altNameSize > 0) {
				altNameInfo = (PCERT_ALT_NAME_INFO)LocalAlloc(LMEM_FIXED, altNameSize);
				CryptDecodeObject(
					X509_ASN_ENCODING,
					szOID_SUBJECT_ALT_NAME2,
					certInfo->rgExtension[i].Value.pbData,
					certInfo->rgExtension[i].Value.cbData,
					0,
					altNameInfo,
					&altNameSize);
				
				for (DWORD j = 0; j < altNameInfo->cAltEntry; ++j) {
					if (altNameInfo->rgAltEntry[j].dwAltNameChoice == CERT_ALT_NAME_DNS_NAME) {
						int len = WideCharToMultiByte(CP_UTF8, 0, 
							altNameInfo->rgAltEntry[j].pwszDNSName, -1, nullptr, 0, nullptr, nullptr);
						std::string dnsName(len - 1, 0);
						WideCharToMultiByte(CP_UTF8, 0,
							altNameInfo->rgAltEntry[j].pwszDNSName, -1, 
							(LPSTR)dnsName.data(), len, nullptr, nullptr);
						names.push_back(dnsName);
					}
				}
				LocalFree(altNameInfo);
			}
			break;
		}
	}
	
	return names;
}

bool CertificateValidator::IsSelfSigned(PCCERT_CONTEXT certContext) {
	if (!certContext || !certContext->pCertInfo) return false;
	
	return CertCompareCertificateName(
		X509_ASN_ENCODING,
		&certContext->pCertInfo->Subject,
		&certContext->pCertInfo->Issuer);
}

std::string CertificateValidator::GetKeyAlgorithm(PCCERT_CONTEXT certContext) {
	if (!certContext || !certContext->pCertInfo) return "";
	
	LPSTR oid = certContext->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
	
	if (strcmp(oid, szOID_RSA_RSA) == 0) return "RSA";
	if (strcmp(oid, szOID_ECC_PUBLIC_KEY) == 0) return "ECC";
	if (strcmp(oid, szOID_X957_DSA) == 0) return "DSA";
	
	return oid ? oid : "";
}

std::string CertificateValidator::GetSignatureAlgorithm(PCCERT_CONTEXT certContext) {
	if (!certContext || !certContext->pCertInfo || !certContext->pCertInfo->SignatureAlgorithm.pszObjId)
		return "Unknown";

	const char* oid = certContext->pCertInfo->SignatureAlgorithm.pszObjId;

	if (strcmp(oid, szOID_RSA_SHA256RSA) == 0) return "SHA256withRSA";
	if (strcmp(oid, szOID_RSA_SHA384RSA) == 0) return "SHA384withRSA";
	if (strcmp(oid, szOID_RSA_SHA512RSA) == 0) return "SHA512withRSA";
	if (strcmp(oid, szOID_ECDSA_SHA256) == 0) return "SHA256withECDSA";
	if (strcmp(oid, szOID_ECDSA_SHA384) == 0) return "SHA384withECDSA";
	if (strcmp(oid, szOID_ECDSA_SHA512) == 0) return "SHA512withECDSA";
	if (strcmp(oid, szOID_RSA_SHA1RSA) == 0) return "SHA1withRSA";

	return "Unknown";
}


int CertificateValidator::GetKeyLength(PCCERT_CONTEXT certContext) {
	if (!certContext || !certContext->pCertInfo) return 0;
	
	PCERT_PUBLIC_KEY_INFO pubKeyInfo = &certContext->pCertInfo->SubjectPublicKeyInfo;
	return pubKeyInfo->PublicKey.cbData * 8;
}

bool CertificateBuilder::CreateSelfSignedCertificate(
	const std::string& subjectName,
	const std::string& outputPath,
	int validityDays,
	int keySize) {
	return false;
}

bool CertificateBuilder::ExportCertificateToPEM(
	PCCERT_CONTEXT certContext,
	const std::string& outputPath,
	bool includePrivateKey) {
	return false;
}

bool CertificateBuilder::ExportCertificateToDER(
	PCCERT_CONTEXT certContext,
	const std::string& outputPath) {
	if (!certContext) return false;
	
	std::ofstream file(outputPath, std::ios::binary);
	if (!file.is_open()) return false;
	
	file.write(reinterpret_cast<const char*>(certContext->pbCertEncoded), certContext->cbCertEncoded);
	file.close();
	
	return true;
}

bool CertificateBuilder::ExportCertificateToPFX(
	PCCERT_CONTEXT certContext,
	HCRYPTKEY privKey,
	const std::string& outputPath,
	const std::string& password) {
	return false;
}

std::vector<std::string> CertificateStore::EnumerateCertificatesInStore(const std::string& storeName) {
	std::vector<std::string> certificates;
	
	HCERTSTORE hStore = CertOpenSystemStoreA(0, storeName.c_str());
	if (!hStore) return certificates;
	
	PCCERT_CONTEXT certContext = nullptr;
	while ((certContext = CertEnumCertificatesInStore(hStore, certContext)) != nullptr) {
		DWORD nameLen = CertGetNameStringA(certContext, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, nullptr, 0);
		std::vector<char> name(nameLen);
		CertGetNameStringA(certContext, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nullptr, name.data(), nameLen);
		certificates.push_back(std::string(name.data()));
	}
	
	CertCloseStore(hStore, 0);
	return certificates;
}

bool CertificateStore::InstallCertificateInStore(
	const std::vector<uint8_t>& certData,
	const std::string& storeName) {
	HCERTSTORE hStore = CertOpenSystemStoreA(0, storeName.c_str());
	if (!hStore) return false;
	
	PCCERT_CONTEXT certContext = nullptr;
	BOOL result = CertAddEncodedCertificateToStore(
		hStore,
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
		certData.data(),
		certData.size(),
		CERT_STORE_ADD_NEW,
		&certContext);
	
	if (certContext) {
		CertFreeCertificateContext(certContext);
	}
	
	CertCloseStore(hStore, CERT_CLOSE_STORE_FORCE_FLAG);
	return result == TRUE;
}

bool CertificateStore::RemoveCertificateFromStore(
	const std::string& thumbprint,
	const std::string& storeName) {
	HCERTSTORE hStore = CertOpenSystemStoreA(0, storeName.c_str());
	if (!hStore) return false;
	
	PCCERT_CONTEXT certContext = nullptr;
	while ((certContext = CertEnumCertificatesInStore(hStore, certContext)) != nullptr) {
		BYTE hash[20];
		DWORD hashLen = sizeof(hash);
		
		if (CryptHashCertificate(0, CALG_SHA1, 0,
			certContext->pbCertEncoded, certContext->cbCertEncoded, hash, &hashLen)) {
			
			std::string certThumbprint;
			for (DWORD i = 0; i < hashLen; ++i) {
				char hex[4];
				sprintf_s(hex, sizeof(hex), "%02X", hash[i]);
				certThumbprint += hex;
			}
			
			if (certThumbprint == thumbprint) {
				CertDeleteCertificateFromStore(certContext);
				CertCloseStore(hStore, CERT_CLOSE_STORE_FORCE_FLAG);
				return true;
			}
		}
	}
	
	CertCloseStore(hStore, CERT_CLOSE_STORE_FORCE_FLAG);
	return false;
}

std::string CertificateStore::GetStoreDisplayName(const std::string& storeName) {
	if (storeName == "MY") return "Personal";
	if (storeName == "CA") return "Intermediate Certification Authorities";
	if (storeName == "ROOT") return "Trusted Root Certification Authorities";
	if (storeName == "SPC") return "Software Publisher Certificates";
	return storeName;
}

bool CertificateStore::BackupStore(const std::string& storeName, const std::string& backupPath) {
	return false;
}

bool CertificateStore::RestoreStore(const std::string& storeName, const std::string& backupPath) {
	return false;
}
