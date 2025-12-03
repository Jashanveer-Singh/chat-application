#include "pch.h"
#include "certificate.h"
#include <fstream>
#include <sstream>
#include <wincrypt.h>
#include <cryptuiapi.h>
#include <wintrust.h>
#include <algorithm>
#include <windows.h>

#pragma comment(lib, "crypt32.lib")
//#pragma comment(lib, "wincrypt.lib")
#pragma comment(lib, "cryptui.lib")
#pragma comment(lib, "wintrust.lib")

HCERTSTORE CertificateHandler::caStore = nullptr;
bool CertificateHandler::caStoreInitialized = false;

std::string GetExecutablePath() {
	char exePath[MAX_PATH];
	if (GetModuleFileNameA(nullptr, exePath, MAX_PATH) == 0) {
		return "";
	}
	std::string fullPath(exePath);
	size_t lastSlash = fullPath.find_last_of('\\');
	if (lastSlash != std::string::npos) {
		return fullPath.substr(0, lastSlash);
	}
	return "";
}

std::string ReadFileContent(const std::string& path);
std::vector<uint8_t> ReadFileBinary(const std::string& path);
std::vector<uint8_t> DecodePEMToDER(const std::string& pemContent);

bool CertificateHandler::LoadCAFolderCertificates() {
	return LoadCAFolderCertificates("");
}

bool CertificateHandler::LoadCAFolderCertificates(const std::string& caFolderPath) {
	if (caStoreInitialized && caStore) {
		return true;
	}
	
	std::string folderPath;
	if (caFolderPath.empty()) {
		std::string exePath = GetExecutablePath();
		if (exePath.empty()) {
			caStoreInitialized = true;
			return false;
		}
		folderPath = exePath + "\\ca";
	} else {
		folderPath = caFolderPath;
	}
	
	caStore = CertOpenStore(CERT_STORE_PROV_MEMORY,
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, nullptr);
	
	if (!caStore) {
		caStoreInitialized = true;
		return false;
	}
	
	WIN32_FIND_DATAA findData;
	HANDLE findHandle = FindFirstFileA((folderPath + "\\*").c_str(), &findData);
	
	if (findHandle == INVALID_HANDLE_VALUE) {
		caStoreInitialized = true;
		return false;
	}
	
	bool foundCerts = false;
	
	do {
		if (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
			continue;
		}
		
		std::string filename(findData.cFileName);
		std::string fullPath = folderPath + "\\" + filename;
		
		size_t dotPos = filename.find_last_of('.');
		if (dotPos == std::string::npos) continue;
		
		std::string ext = filename.substr(dotPos);
		std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
		
		bool isPEM = (ext == ".pem" || ext == ".crt" || ext == ".cer");
		bool isDER = (ext == ".der");
		
		if (!isPEM && !isDER) continue;
		
		std::vector<uint8_t> certData;
		
		if (isPEM) {
			std::string pemContent = ReadFileContent(fullPath);
			if (pemContent.empty()) continue;
			certData = DecodePEMToDER(pemContent);
		} else {
			certData = ReadFileBinary(fullPath);
		}
		
		if (certData.empty()) continue;
		
		PCCERT_CONTEXT certContext = nullptr;
		if (CertAddEncodedCertificateToStore(
			caStore,
			X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
			certData.data(),
			(DWORD)certData.size(),
			CERT_STORE_ADD_REPLACE_EXISTING,
			&certContext)) {
			
			foundCerts = true;
			if (certContext) {
				CertFreeCertificateContext(certContext);
			}
		}
		
	} while (FindNextFileA(findHandle, &findData));
	
	FindClose(findHandle);
	caStoreInitialized = true;
	return foundCerts;
}

CertificateHandler::CertificateHandler() 
	: certContext(nullptr), certStore(nullptr) {
}

CertificateHandler::~CertificateHandler() {
	if (certContext) {
		CertFreeCertificateContext(certContext);
		certContext = nullptr;
	}
	if (certStore) {
		CertCloseStore(certStore, 0);
		certStore = nullptr;
	}
}

std::string ReadFileContent(const std::string& path) {
	std::ifstream file(path, std::ios::binary);
	if (!file.is_open()) return "";
	
	std::stringstream buffer;
	buffer << file.rdbuf();
	return buffer.str();
}

std::vector<uint8_t> ReadFileBinary(const std::string& path) {
	std::ifstream file(path, std::ios::binary);
	if (!file.is_open()) return {};
	
	file.seekg(0, std::ios::end);
	size_t fileSize = file.tellg();
	file.seekg(0, std::ios::beg);
	
	std::vector<uint8_t> data(fileSize);
	file.read(reinterpret_cast<char*>(data.data()), fileSize);
	file.close();
	
	return data;
}

bool IsPEMFormat(const std::string& content) {
	return !content.empty() && content.find("-----BEGIN") != std::string::npos;
}

std::vector<uint8_t> DecodeBase64(const std::string& base64) {
	DWORD decodedLen = 0;
	if (!CryptStringToBinaryA(base64.c_str(), base64.length(), 
		CRYPT_STRING_BASE64, nullptr, &decodedLen, nullptr, nullptr)) {
		return {};
	}
	
	std::vector<uint8_t> decoded(decodedLen);
	if (!CryptStringToBinaryA(base64.c_str(), base64.length(),
		CRYPT_STRING_BASE64, decoded.data(), &decodedLen, nullptr, nullptr)) {
		return {};
	}
	
	return decoded;
}

std::vector<uint8_t> DecodePEMToDER(const std::string& pemContent) {
	size_t beginPos = pemContent.find("-----BEGIN");
	if (beginPos == std::string::npos) return {};
	
	size_t endPos = pemContent.find("-----END");
	if (endPos == std::string::npos) return {};
	
	size_t contentStart = pemContent.find('\n', beginPos) + 1;
	size_t contentEnd = pemContent.rfind('\n', endPos);
	
	std::string base64Content = pemContent.substr(contentStart, contentEnd - contentStart);
	
	size_t pos = 0;
	while (pos < base64Content.length()) {
		if (base64Content[pos] == '\n' || base64Content[pos] == '\r' || 
		    base64Content[pos] == ' ' || base64Content[pos] == '\t') {
			base64Content.erase(pos, 1);
		} else {
			pos++;
		}
	}
	
	return DecodeBase64(base64Content);
}

CertificateHandler* CertificateHandler::LoadCertificateFromPEM(const std::string& pemPath) {
	std::string pemContent = ReadFileContent(pemPath);
	if (pemContent.empty()) return nullptr;
	
	std::vector<uint8_t> derData = DecodePEMToDER(pemContent);
	if (derData.empty()) return nullptr;
	
	CertificateHandler* handler = new CertificateHandler();
	handler->certificateBytes = derData;
	
	HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, nullptr);
	if (!store) {
		delete handler;
		return nullptr;
	}
	
	handler->certStore = store;
	
	if (!CertAddEncodedCertificateToStore(
		store,
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
		derData.data(),
		(DWORD)derData.size(),
		CERT_STORE_ADD_NEW,
		&handler->certContext)) {
		
		delete handler;
		return nullptr;
	}
	
	if (handler->certContext && handler->certContext->pCertInfo) {
		PCERT_PUBLIC_KEY_INFO pubKeyInfo = &handler->certContext->pCertInfo->SubjectPublicKeyInfo;
		handler->publicKeyBytes.assign(
			pubKeyInfo->PublicKey.pbData,
			pubKeyInfo->PublicKey.pbData + pubKeyInfo->PublicKey.cbData
		);
	}
	
	return handler;
}

CertificateHandler* CertificateHandler::LoadCertificateFromDER(const std::string& derPath) {
	std::vector<uint8_t> derData = ReadFileBinary(derPath);
	if (derData.empty()) return nullptr;
	
	CertificateHandler* handler = new CertificateHandler();
	handler->certificateBytes = derData;
	
	HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY,
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, nullptr);
	if (!store) {
		delete handler;
		return nullptr;
	}
	
	handler->certStore = store;
	
	if (!CertAddEncodedCertificateToStore(
		store,
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
		derData.data(),
		(DWORD)derData.size(),
		CERT_STORE_ADD_NEW,
		&handler->certContext)) {
		
		delete handler;
		return nullptr;
	}
	
	return handler;
}

CertificateHandler* CertificateHandler::LoadCertificateFromPFX(const std::string& pfxPath, const std::string& password) {
	std::vector<uint8_t> pfxData = ReadFileBinary(pfxPath);
	if (pfxData.empty()) return nullptr;
	
	CRYPT_DATA_BLOB pfxBlob;
	pfxBlob.pbData = pfxData.data();
	pfxBlob.cbData = (DWORD)pfxData.size();
	
	DWORD flags = CRYPT_USER_KEYSET;
	
	if (!password.empty()) {
		int wideLength = MultiByteToWideChar(CP_UTF8, 0, password.c_str(), -1, nullptr, 0);
		std::vector<wchar_t> widePassword(wideLength);
		MultiByteToWideChar(CP_UTF8, 0, password.c_str(), -1, widePassword.data(), wideLength);
		
		HCERTSTORE store = PFXImportCertStore(&pfxBlob, widePassword.data(), flags);
		if (!store) return nullptr;
		
		CertificateHandler* handler = new CertificateHandler();
		handler->certificateBytes = pfxData;
		handler->certStore = store;
		handler->certContext = CertEnumCertificatesInStore(store, nullptr);
		
		if (!handler->certContext) {
			delete handler;
			return nullptr;
		}
		
		return handler;
	} else {
		HCERTSTORE store = PFXImportCertStore(&pfxBlob, nullptr, flags);
		if (!store) return nullptr;
		
		CertificateHandler* handler = new CertificateHandler();
		handler->certificateBytes = pfxData;
		handler->certStore = store;
		handler->certContext = CertEnumCertificatesInStore(store, nullptr);
		
		if (!handler->certContext) {
			delete handler;
			return nullptr;
		}
		
		return handler;
	}
}

CertificateHandler* CertificateHandler::LoadFromSystemStore(const std::string& certName, const std::string& storeName) {
	HCERTSTORE systemStore = CertOpenSystemStoreA(0, storeName.c_str());
	if (!systemStore) return nullptr;
	
	int wideCertLen = MultiByteToWideChar(CP_UTF8, 0, certName.c_str(), -1, nullptr, 0);
	std::vector<wchar_t> wideCertName(wideCertLen);
	MultiByteToWideChar(CP_UTF8, 0, certName.c_str(), -1, wideCertName.data(), wideCertLen);
	
	PCCERT_CONTEXT certContext = CertFindCertificateInStore(
		systemStore,
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
		0,
		CERT_FIND_SUBJECT_STR,
		wideCertName.data(),
		nullptr);
	
	if (!certContext) {
		CertCloseStore(systemStore, 0);
		return nullptr;
	}
	
	CertificateHandler* handler = new CertificateHandler();
	handler->certStore = systemStore;
	handler->certContext = CertDuplicateCertificateContext(certContext);
	
	if (handler->certContext && handler->certContext->pCertInfo) {
		handler->certificateBytes.assign(
			handler->certContext->pbCertEncoded,
			handler->certContext->pbCertEncoded + handler->certContext->cbCertEncoded
		);
		
		PCERT_PUBLIC_KEY_INFO pubKeyInfo = &handler->certContext->pCertInfo->SubjectPublicKeyInfo;
		handler->publicKeyBytes.assign(
			pubKeyInfo->PublicKey.pbData,
			pubKeyInfo->PublicKey.pbData + pubKeyInfo->PublicKey.cbData
		);
	}
	
	return handler;
}

std::string CertNameToString(PCCERT_CONTEXT certContext, DWORD type) {
	if (!certContext) return "";
	
	DWORD bufferLen = CertGetNameStringA(
		certContext,
		type,
		0,
		nullptr,
		nullptr,
		0);
	
	if (bufferLen == 0) return "";
	
	std::vector<char> buffer(bufferLen);
	CertGetNameStringA(
		certContext,
		type,
		0,
		nullptr,
		buffer.data(),
		bufferLen);
	
	return std::string(buffer.data());
}

std::string CertificateHandler::GetSubjectName() const {
	return CertNameToString(certContext, CERT_NAME_SIMPLE_DISPLAY_TYPE);
}

std::string CertificateHandler::GetIssuerName() const {
	if (!certContext) return "";
	return CertNameToString(certContext, CERT_NAME_SIMPLE_DISPLAY_TYPE);
}

std::string CertificateHandler::GetSerialNumber() const {
	if (!certContext || !certContext->pCertInfo) return "";
	
	PCRYPT_INTEGER_BLOB serial = &certContext->pCertInfo->SerialNumber;
	std::string result;
	
	for (int i = (int)serial->cbData - 1; i >= 0; --i) {
		char hex[4];
		sprintf_s(hex, sizeof(hex), "%02X", serial->pbData[i]);
		result += hex;
		if (i > 0) result += ":";
	}
	
	return result;
}

std::string CertificateHandler::GetThumbprint() const {
	if (!certContext) return "";
	
	DWORD hashLen = 0;
	BYTE hash[32];
	
	if (!CryptHashCertificate(
		0,
		CALG_SHA1,
		0,
		certContext->pbCertEncoded,
		certContext->cbCertEncoded,
		hash,
		&hashLen)) {
		return "";
	}
	
	std::string result;
	for (DWORD i = 0; i < hashLen; ++i) {
		char hex[4];
		sprintf_s(hex, sizeof(hex), "%02X", hash[i]);
		result += hex;
		if (i < hashLen - 1) result += ":";
	}
	
	return result;
}

bool CertificateHandler::ValidateCertificateChain() const {
	if (!certContext) return false;
	
	HCERTSTORE storeForChain = certContext->hCertStore;
	
	if (caStore && caStoreInitialized) {
		storeForChain = caStore;
	}
	
	CERT_CHAIN_PARA chainParams = { 0 };
	chainParams.cbSize = sizeof(CERT_CHAIN_PARA);
	
	PCCERT_CHAIN_CONTEXT chainContext = nullptr;
	if (!CertGetCertificateChain(
		nullptr,
		certContext,
		nullptr,
		storeForChain,
		&chainParams,
		0,
		nullptr,
		&chainContext)) {
		return false;
	}
	
	CERT_CHAIN_POLICY_PARA policyParams = { 0 };
	policyParams.cbSize = sizeof(CERT_CHAIN_POLICY_PARA);
	
	CERT_CHAIN_POLICY_STATUS policyStatus = { 0 };
	policyStatus.cbSize = sizeof(CERT_CHAIN_POLICY_STATUS);
	
	BOOL result = CertVerifyCertificateChainPolicy(
		CERT_CHAIN_POLICY_BASE,
		chainContext,
		&policyParams,
		&policyStatus);
	
	CertFreeCertificateChain(chainContext);
	
	return result && policyStatus.dwError == 0;
}

bool CertificateHandler::VerifySignature(const std::vector<uint8_t>& data, const std::vector<uint8_t>& signature) const {
	if (!certContext || !certContext->pCertInfo) return false;
	
	PCERT_PUBLIC_KEY_INFO pubKeyInfo = &certContext->pCertInfo->SubjectPublicKeyInfo;
	
	HCRYPTKEY hPubKey = 0;
	if (!CryptImportPublicKeyInfo(
		0,
		X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
		pubKeyInfo,
		&hPubKey)) {
		return false;
	}
	
	HCRYPTHASH hHash = 0;
	if (!CryptCreateHash(0, CALG_SHA_256, 0, 0, &hHash)) {
		CryptDestroyKey(hPubKey);
		return false;
	}
	
	if (!CryptHashData(hHash, (PBYTE)data.data(), (DWORD)data.size(), 0)) {
		CryptDestroyHash(hHash);
		CryptDestroyKey(hPubKey);
		return false;
	}
	
	BOOL result = CryptVerifySignature(hHash, 
		(PBYTE)signature.data(), 
		(DWORD)signature.size(), 
		hPubKey, 
		nullptr, 
		0);
	
	CryptDestroyHash(hHash);
	CryptDestroyKey(hPubKey);
	
	return result == TRUE;
}

const std::vector<uint8_t>& CertificateHandler::GetPublicKeyBytes() const {
	return publicKeyBytes;
}

const std::vector<uint8_t>& CertificateHandler::GetCertificateBytes() const {
	return certificateBytes;
}

PCCERT_CONTEXT CertificateHandler::GetCertContext() const {
	return certContext;
}

HCERTSTORE CertificateHandler::GetCAStore() const {
	return caStore;
}

bool CertificateHandler::IsValid() const {
	return certContext != nullptr && !certificateBytes.empty();
}
