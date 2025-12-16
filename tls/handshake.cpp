#include "pch.h"
#include "handshake.h"
#include "util.h"
#include "securityParameters.h"
#include "cipher.h"
#include "certificate.h"
#include <cstring>
#include <random>
#include <iostream>

// ============================================================================
// Message Serialization/Deserialization (Already implemented above)
// ============================================================================

void TLSClientHello::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(version));
	TLSUtil::appendVector(buffer, std::vector<uint8_t>(random, random + 32));
	// Session ID (empty for now)
	TLSUtil::appendUInt8(buffer, 0);
	// Cipher Suites
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(cipherSuites.size() * 2));
	for (const auto& suite : cipherSuites) {
		TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(suite));
	}
	// Compression Methods (null only)
	TLSUtil::appendUInt8(buffer, 1);
	TLSUtil::appendUInt8(buffer, 0);
	// Extensions
	std::vector<uint8_t> extensionsData;
	for (const auto& ext : extensions) {
		std::vector<uint8_t> extData;
		ext->appendBytes(extData);
		TLSUtil::appendUInt16(extensionsData, static_cast<uint16_t>(ext->getType()));
		TLSUtil::appendUInt16(extensionsData, static_cast<uint16_t>(extData.size()));
		TLSUtil::appendVector(extensionsData, extData);
	}
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(extensionsData.size()));
	TLSUtil::appendVector(buffer, extensionsData);
}

void TLSClientHello::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	version = static_cast<TLSVersion>(TLSUtil::readUInt16(data, offset));
	for (size_t i = 0; i < 32; ++i) {
		random[i] = TLSUtil::readUInt8(data, offset);
	}
	uint8_t sessionIdLen = TLSUtil::readUInt8(data, offset);
	offset += sessionIdLen;
	uint16_t cipherSuitesLen = TLSUtil::readUInt16(data, offset);
	for (size_t i = 0; i < cipherSuitesLen / 2; ++i) {
		TLSCipherSuite suite = static_cast<TLSCipherSuite>(TLSUtil::readUInt16(data, offset));
		if (TLSUtil::isValidCipherSuite(suite)) cipherSuites.push_back(suite);
	}
	uint8_t compMethodsLen = TLSUtil::readUInt8(data, offset);
	offset += compMethodsLen;
	uint16_t extensionsLen = TLSUtil::readUInt16(data, offset);
	size_t extensionsEnd = offset + extensionsLen;
	// extensions are not parsed and add to extensions vector here
	while (offset < extensionsEnd) {
		TLSExtensionType extType = static_cast<TLSExtensionType>(TLSUtil::readUInt16(data, offset));
		uint16_t extDataLen = TLSUtil::readUInt16(data, offset);
		Extension* ext{ nullptr };
		if (extType == TLSExtensionType::KeyShare) {
			ext = new KeyShareClientExtension;
		}
		else {
			ext = ExtensionFactory(extType, true);
		}
		ext->fromBytes(std::vector<uint8_t>(data.begin() + offset, data.begin() + offset + extDataLen));
		offset += extDataLen;
		extensions.push_back(std::unique_ptr<Extension>{ext});
	}
}

void TLSServerHello::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(version));
	TLSUtil::appendVector(buffer, std::vector<uint8_t>(random, random + 32));
	TLSUtil::appendUInt8(buffer, 0);
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(selectedCipherSuite));
	TLSUtil::appendUInt8(buffer, 0);
	std::vector<uint8_t> extensionsData;
	for (const auto& ext : extensions) {
		std::vector<uint8_t> extData;
		ext->appendBytes(extData);
		TLSUtil::appendUInt16(extensionsData, static_cast<uint16_t>(ext->getType()));
		TLSUtil::appendUInt16(extensionsData, static_cast<uint16_t>(extData.size()));
		TLSUtil::appendVector(extensionsData, extData);
	}
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(extensionsData.size()));
	TLSUtil::appendVector(buffer, extensionsData);
}

void TLSServerHello::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	version = static_cast<TLSVersion>(TLSUtil::readUInt16(data, offset));
	for (size_t i = 0; i < 32; ++i) {
		random[i] = TLSUtil::readUInt8(data, offset);
	}
	uint8_t sessionIdLen = TLSUtil::readUInt8(data, offset);
	offset += sessionIdLen;
	selectedCipherSuite = static_cast<TLSCipherSuite>(TLSUtil::readUInt16(data, offset));
	offset += 1;
	uint16_t extensionsLen = TLSUtil::readUInt16(data, offset);
	size_t extensionsEnd = offset + extensionsLen;
	while (offset < extensionsEnd) {
		TLSExtensionType extType = static_cast<TLSExtensionType>(TLSUtil::readUInt16(data, offset));
		uint16_t extDataLen = TLSUtil::readUInt16(data, offset);
		Extension* ext{ nullptr };
		if (extType == TLSExtensionType::KeyShare) {
			ext = new KeyShareServerExtension;
		}
		else {
			ext = ExtensionFactory(extType, false);
		}
		ext->fromBytes(std::vector<uint8_t>{data.begin() + offset, data.begin() + offset + extDataLen});
		offset += extDataLen;
		extensions.push_back(std::unique_ptr<Extension>{ ext });
	}
}

void TLSEncryptedExtensions::appendBytes(std::vector<uint8_t>& buffer) const {
	std::vector<uint8_t> extensionsData;
	for (const auto& ext : extensions) {
		std::vector<uint8_t> extData;
		ext->appendBytes(extData);
		TLSUtil::appendUInt16(extensionsData, static_cast<uint16_t>(ext->getType()));
		TLSUtil::appendUInt16(extensionsData, static_cast<uint16_t>(extData.size()));
		TLSUtil::appendVector(extensionsData, extData);
	}
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(extensionsData.size()));
	TLSUtil::appendVector(buffer, extensionsData);
}

void TLSEncryptedExtensions::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	uint16_t extensionsLen = TLSUtil::readUInt16(data, offset);
	size_t extensionsEnd = offset + extensionsLen;
	while (offset < extensionsEnd) {
		TLSExtensionType extType = static_cast<TLSExtensionType>(TLSUtil::readUInt16(data, offset));
		uint16_t extDataLen = TLSUtil::readUInt16(data, offset);
		Extension* ext = ExtensionFactory(extType, true);
		ext->fromBytes(std::vector<uint8_t>{data.begin() + offset, data.begin() + offset + extDataLen});
		offset += extDataLen;
		extensions.push_back(std::unique_ptr<Extension>{ext});
	}
}

void TLSFinished::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(verifyData.size()));
	TLSUtil::appendVector(buffer, verifyData);
}

void TLSFinished::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	uint16_t verifyDataLen = TLSUtil::readUInt16(data, offset);
	verifyData = TLSUtil::readBytes(data, offset, verifyDataLen);
}

void TLSEarlyDataEnd::appendBytes(std::vector<uint8_t>& buffer) const {}

void TLSEarlyDataEnd::fromBytes(const std::vector<uint8_t>& data) {}

void TLSNewSessionTicket::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt32(buffer, 0);
	TLSUtil::appendUInt32(buffer, 0);
	TLSUtil::appendUInt16(buffer, 0);
	TLSUtil::appendUInt16(buffer, 0);
	TLSUtil::appendUInt16(buffer, 0);
}

void TLSNewSessionTicket::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	uint32_t ticketLifetime = TLSUtil::readUInt32(data, offset);
	uint32_t ticketAgeAdd = TLSUtil::readUInt32(data, offset);
	uint16_t nonceLen = TLSUtil::readUInt16(data, offset);
	if (nonceLen > 0) {
		auto nonce = TLSUtil::readBytes(data, offset, nonceLen);
	}
	uint16_t ticketLen = TLSUtil::readUInt16(data, offset);
	if (ticketLen > 0) {
		auto ticket = TLSUtil::readBytes(data, offset, ticketLen);
	}
	uint16_t extensionsLen = TLSUtil::readUInt16(data, offset);
}

void TLSCertificate::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt24(buffer, 0);
	TLSUtil::appendUInt24(buffer, 0);
}

void TLSCertificate::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	uint32_t certContextLen = TLSUtil::readUInt24(data, offset);
	if (certContextLen > 0) {
		auto certContext = TLSUtil::readBytes(data, offset, certContextLen);
	}
	uint32_t certListLen = TLSUtil::readUInt24(data, offset);
	if (certListLen > 0) {
		size_t certListEnd = offset + certListLen;
		while (offset < certListEnd) {
			uint32_t certLen = TLSUtil::readUInt24(data, offset);
			auto certData = TLSUtil::readBytes(data, offset, certLen);
		}
	}
}

void TLSCertificateRequest::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt8(buffer, certificateTypesLength);
	TLSUtil::appendUInt8(buffer, 0x02);
}

void TLSCertificateRequest::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	certificateTypesLength = TLSUtil::readUInt8(data, offset);
	if (certificateTypesLength > 0) {
		auto certTypes = TLSUtil::readBytes(data, offset, certificateTypesLength);
	}
}

void TLSKeyUpdate::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt8(buffer, updateRequested);
}

void TLSKeyUpdate::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	updateRequested = TLSUtil::readUInt8(data, offset);
}

void TLSMessageHash::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendBytes(buffer, hash, 32);
}

void TLSMessageHash::fromBytes(const std::vector<uint8_t>& data) {
	if (data.size() < 32) {
		throw std::exception("Message hash data too small");
	}
	std::memcpy(hash, data.data(), 32);
}

void TLSCertificateVerify::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(scheme));
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(signature.size()));
	TLSUtil::appendVector(buffer, signature);
}

void TLSCertificateVerify::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	scheme = static_cast<TLSSignatureScheme>(TLSUtil::readUInt16(data, offset));
	uint16_t signatureLen = TLSUtil::readUInt16(data, offset);
	signature = TLSUtil::readBytes(data, offset, signatureLen);
}

void TLSHandshakeHeader::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt8(buffer, static_cast<uint8_t>(type));
	TLSUtil::appendUInt24(buffer, length);
}

void TLSHandshakeHeader::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset = 0;
	type = static_cast<TLSHandshakeType>(TLSUtil::readUInt8(data, offset));
	length = TLSUtil::readUInt24(data, offset);
}

// ============================================================================
// Helper Functions for TLS 1.3 Handshake
// ============================================================================

// Get hash algorithm name for cipher suite
static LPCWSTR GetHashAlgorithmName(TLSCipherSuite suite) {
	switch (suite) {
		case TLSCipherSuite::TLS_AES_128_GCM_SHA256:
		case TLSCipherSuite::TLS_CHACHA20_POLY1305_SHA256:
		case TLSCipherSuite::TLS_AES_128_CCM_SHA256:
			return L"SHA256";
		case TLSCipherSuite::TLS_AES_256_GCM_SHA384:
		case TLSCipherSuite::TLS_AES_256_CCM_SHA384:
			return L"SHA384";
		default:
			return L"SHA256";
	}
}

// Calculate transcript hash of all handshake messages so far
static std::vector<uint8_t> CalculateTranscriptHash(
	const std::vector<std::vector<uint8_t>>& handshakeMessages,
	TLSCipherSuite suite) {
	
	// Concatenate all handshake messages
	std::vector<uint8_t> transcript;
	for (const auto& msg : handshakeMessages) {
		transcript.insert(transcript.end(), msg.begin(), msg.end());
	}
	
	// Hash the transcript
	try {
		std::unique_ptr<HashAlgorithm> hash(HashAlgorithm::Create(suite));
		if (hash) {
			return hash->Hash(transcript);
		}
	} catch (...) {
		// Fallback: return empty hash
	}
	
	LPCWSTR hashAlg = GetHashAlgorithmName(suite);
	size_t hashLen = (wcscmp(hashAlg, L"SHA384") == 0) ? 48 : 32;
	return std::vector<uint8_t>(hashLen, 0);
}

// Extract key share extension
static std::vector<uint8_t> ExtractKeyShareFromExtensions(
	const std::vector<std::unique_ptr<Extension>>& extensions,
	TLSNamedGroup& selectedGroup) {
	
	for (const auto& ext : extensions) {
		if (ext->getType() == TLSExtensionType::KeyShare) {
			auto keyShareExt = dynamic_cast<KeyShareClientExtension*>(ext.get());
			if (keyShareExt && !keyShareExt->keyShares.empty()) {
				selectedGroup = keyShareExt->keyShares[0].group;
				return keyShareExt->keyShares[0].keyExchangeData;
			}
		}
	}
	return {};
}

// Build signature context for CertificateVerify per RFC 8446
static std::vector<uint8_t> BuildSignatureContext(
	const std::string& contextString,
	const std::vector<uint8_t>& transcriptHash) {
	
	std::vector<uint8_t> context;
	// 64 space bytes
	context.insert(context.end(), 64, 0x20);
	// Context string: "TLS 1.3, " + role
	std::string fullContext = "TLS 1.3, " + contextString;
	context.insert(context.end(), fullContext.begin(), fullContext.end());
	// Null byte
	context.push_back(0x00);
	// Transcript hash
	context.insert(context.end(), transcriptHash.begin(), transcriptHash.end());
	
	return context;
}

// ============================================================================
// HandshakeHandler Implementation
// ============================================================================

HandshakeHandler::HandshakeHandler(SOCKET sock, bool isClient) 
	: sock(sock), isClient(isClient) {
	if (isClient) {
		clientState = TLSClientStateMachineState::WAITING_FOR_SERVER_HELLO;
		sendClientHello();
	} else {
		serverState = TLSServerStateMachineState::WAITING_FOR_CLIENT_HELLO;
	}
}

HandshakeHandler::~HandshakeHandler() {
}

HandshakeHandler* HandshakeHandler::Create(SOCKET sock, bool isClient) {
	if (sock == INVALID_SOCKET) {
		return nullptr;
	}
	return new HandshakeHandler(sock, isClient);
}

void HandshakeHandler::sendClientHello() {
	TLSClientHello clientHello;
	clientHello.version = TLSVersion::TLS_1_2;  // Legacy version for compatibility

	// Generate client random
	std::random_device rd;
	std::mt19937 gen(rd());
	std::uniform_int_distribution<> dis(0, 255);
	
	for (int i = 0; i < 32; ++i) {
		clientHello.random[i] = static_cast<uint8_t>(dis(gen));
		negotiationData.clientRandom[i] = clientHello.random[i];
	}

	// Add cipher suites
	clientHello.cipherSuites.push_back(TLSCipherSuite::TLS_AES_128_GCM_SHA256);
	clientHello.cipherSuites.push_back(TLSCipherSuite::TLS_AES_256_GCM_SHA384);

	// Add Supported Versions extension
	auto supportedVersions = std::make_unique<SupportedVersionsClientExtension>();
	supportedVersions->versions.push_back(TLSVersion::TLS_1_3);
	clientHello.extensions.push_back(std::move(supportedVersions));

	// Add Supported Groups extension
	auto supportedGroups = std::make_unique<SupportedGroupsExtension>();
	supportedGroups->namedGroups.push_back(TLSNamedGroup::X25519);
	supportedGroups->namedGroups.push_back(TLSNamedGroup::secp256r1);
	clientHello.extensions.push_back(std::move(supportedGroups));

	// Add Signature Algorithms extension
	auto sigAlgs = std::make_unique<SignatureAlgorithmsExtension>();
	sigAlgs->signatureSchemes.push_back(TLSSignatureScheme::RSA_PSS_RSAE_SHA256);
	sigAlgs->signatureSchemes.push_back(TLSSignatureScheme::ECDSA_SECP256R1_SHA256);
	clientHello.extensions.push_back(std::move(sigAlgs));

	// Add Key Share extension
	auto keyShareExt = std::make_unique<KeyShareClientExtension>();
	KeyShareEntry entry;
	entry.group = TLSNamedGroup::secp256r1;
	try {
		//KeyShare ks(TLSNamedGroup::secp256r1);
		keyShare = std::make_unique<KeyShare>(TLSNamedGroup::secp256r1);
		entry.keyExchangeData = keyShare->getPublicKey();
	} catch (...) {
		entry.keyExchangeData.resize(32, 0x00);
	}
	keyShareExt->keyShares.push_back(entry);
	clientHello.extensions.push_back(std::move(keyShareExt));

	// Serialize ClientHello
	std::vector<uint8_t> clientHelloData;
	clientHello.appendBytes(clientHelloData);

	// Wrap in handshake message
	std::vector<uint8_t> handshakeMessage;
	TLSUtil::appendUInt8(handshakeMessage, static_cast<uint8_t>(TLSHandshakeType::CLIENT_HELLO));
	TLSUtil::appendUInt24(handshakeMessage, static_cast<uint32_t>(clientHelloData.size()));
	TLSUtil::appendVector(handshakeMessage, clientHelloData);

	// Send via TLS record
	TLSUtil::SendRecord(sock, TLSContentType::HANDSHAKE, TLSVersion::TLS_1_2, handshakeMessage);
	
	// Store for transcript
	handshakeMessages.push_back(handshakeMessage);
}

void HandshakeHandler::sendServerHello() {
	TLSServerHello serverHello;
	serverHello.version = TLSVersion::TLS_1_2;

	std::random_device rd;
	std::mt19937 gen(rd());
	std::uniform_int_distribution<> dis(0, 255);
	
	for (int i = 0; i < 32; ++i) {
		serverHello.random[i] = static_cast<uint8_t>(dis(gen));
		negotiationData.serverRandom[i] = serverHello.random[i];
	}

	serverHello.selectedCipherSuite = negotiationData.cipherSuite;

	// Add Supported Versions extension
	auto supportedVersions = std::make_unique<SupportedVersionServerExtension>();
	supportedVersions->selectedVersion = TLSVersion::TLS_1_3;
	serverHello.extensions.push_back(std::move(supportedVersions));

	// Add Key Share extension
	auto keyShareExt = std::make_unique<KeyShareServerExtension>();
	keyShareExt->keyShare.group = TLSNamedGroup::secp256r1;
	try {
		keyShareExt->keyShare.keyExchangeData = keyShare->getPublicKey();
	} catch (...) {
		keyShareExt->keyShare.keyExchangeData.resize(32, 0x01);
	}
	serverHello.extensions.push_back(std::move(keyShareExt));

	std::vector<uint8_t> serverHelloData;
	serverHello.appendBytes(serverHelloData);

	std::vector<uint8_t> handshakeMessage;
	TLSUtil::appendUInt8(handshakeMessage, static_cast<uint8_t>(TLSHandshakeType::SERVER_HELLO));
	TLSUtil::appendUInt24(handshakeMessage, static_cast<uint32_t>(serverHelloData.size()));
	TLSUtil::appendVector(handshakeMessage, serverHelloData);

	TLSUtil::SendRecord(sock, TLSContentType::HANDSHAKE, TLSVersion::TLS_1_2, handshakeMessage);
	handshakeMessages.push_back(handshakeMessage);
}

void HandshakeHandler::sendEncryptedExtensions() {
	TLSEncryptedExtensions encryptedExt;
	
	// Can add extensions here if needed
	// For now, empty extensions list

	std::vector<uint8_t> encryptedExtData;
	encryptedExt.appendBytes(encryptedExtData);

	std::vector<uint8_t> handshakeMessage;
	TLSUtil::appendUInt8(handshakeMessage, static_cast<uint8_t>(TLSHandshakeType::ENCRYPTED_EXTENSIONS));
	TLSUtil::appendUInt24(handshakeMessage, static_cast<uint32_t>(encryptedExtData.size()));
	TLSUtil::appendVector(handshakeMessage, encryptedExtData);

	TLSUtil::SendRecord(sock, TLSContentType::HANDSHAKE, TLSVersion::TLS_1_2, handshakeMessage);
	handshakeMessages.push_back(handshakeMessage);
}

void HandshakeHandler::sendCertificate() {
	TLSCertificate cert;
	
	// Load server certificate using CertificateHandler
	try {
		CertificateHandler* serverCert = CertificateHandler::LoadCertificateFromPEM("server.pem");
		if (serverCert && serverCert->IsValid()) {
			std::cerr << "certificate is loaded\n";
			cert.certBytes = serverCert->GetCertificateBytes();
			// In real implementation, would serialize certificate properly
			delete serverCert;
		}
		else {
		std::cerr << "Failed to load server certificate." << std::endl;

		}
	} catch (...) {
		// Fallback: send empty certificate
	}

	std::vector<uint8_t> certData;
	cert.appendBytes(certData);

	std::vector<uint8_t> handshakeMessage;
	TLSUtil::appendUInt8(handshakeMessage, static_cast<uint8_t>(TLSHandshakeType::CERTIFICATE));
	TLSUtil::appendUInt24(handshakeMessage, static_cast<uint32_t>(certData.size()));
	TLSUtil::appendVector(handshakeMessage, certData);

	TLSUtil::SendRecord(sock, TLSContentType::HANDSHAKE, TLSVersion::TLS_1_2, handshakeMessage);
	handshakeMessages.push_back(handshakeMessage);
}

void HandshakeHandler::sendCertificateVerify() {
	TLSCertificateVerify certVerify;
	certVerify.scheme = TLSSignatureScheme::RSA_PSS_RSAE_SHA256;
	
	// Calculate transcript hash for signature
	auto transcriptHash = CalculateTranscriptHash(handshakeMessages, negotiationData.cipherSuite);
	
	// Build signature context per RFC 8446
	auto signatureContext = BuildSignatureContext("server CertificateVerify", transcriptHash);
	
	// In real implementation, would sign with server's private key
	certVerify.signature.resize(256, 0x00);

	std::vector<uint8_t> certVerifyData;
	certVerify.appendBytes(certVerifyData);

	std::vector<uint8_t> handshakeMessage;
	TLSUtil::appendUInt8(handshakeMessage, static_cast<uint8_t>(TLSHandshakeType::CERTIFICATE_VERIFY));
	TLSUtil::appendUInt24(handshakeMessage, static_cast<uint32_t>(certVerifyData.size()));
	TLSUtil::appendVector(handshakeMessage, certVerifyData);

	TLSUtil::SendRecord(sock, TLSContentType::HANDSHAKE, TLSVersion::TLS_1_2, handshakeMessage);
	handshakeMessages.push_back(handshakeMessage);
}

void HandshakeHandler::sendCertificateRequest() {
	TLSCertificateRequest certReq;
	certReq.certificateTypesLength = 1;

	std::vector<uint8_t> certReqData;
	certReq.appendBytes(certReqData);

	std::vector<uint8_t> handshakeMessage;
	TLSUtil::appendUInt8(handshakeMessage, static_cast<uint8_t>(TLSHandshakeType::CERTIFICATE_REQUEST));
	TLSUtil::appendUInt24(handshakeMessage, static_cast<uint32_t>(certReqData.size()));
	TLSUtil::appendVector(handshakeMessage, certReqData);

	TLSUtil::SendRecord(sock, TLSContentType::HANDSHAKE, TLSVersion::TLS_1_2, handshakeMessage);
	handshakeMessages.push_back(handshakeMessage);
}

void HandshakeHandler::sendFinished() {
	TLSFinished finished;
	
	// Derive finished key and MAC using TLS 1.3 key schedule
	try {
		LPCWSTR hashAlg = GetHashAlgorithmName(negotiationData.cipherSuite);
		HKDF hkdf(hashAlg);
		
		// Use appropriate traffic secret (client or server)
		const auto& trafficSecret = isClient ? 
			negotiationData.serverHsTrafficSecret : 
			negotiationData.clientHsTrafficSecret;
		
		if (!trafficSecret.empty()) {
			// Derive finished_key = HKDF-Expand-Label(traffic_secret, "finished", "", hash_length)
			auto finishedKey = hkdf.ExpandLabel(
				trafficSecret,
				"finished",
				{},
				hkdf.hashLength());
			
			// Calculate transcript hash
			auto transcriptHash = CalculateTranscriptHash(handshakeMessages, negotiationData.cipherSuite);
			
			// Compute verify_data = HMAC(finished_key, transcript_hash)
			std::unique_ptr<HashAlgorithm> hash(HashAlgorithm::Create(negotiationData.cipherSuite));
			if (hash) {
				finished.verifyData = hash->HMAC(finishedKey, transcriptHash);
			} else {
				finished.verifyData.resize(32, 0x00);
			}
		} else {
			finished.verifyData.resize(32, 0x00);
		}
	} catch (...) {
		finished.verifyData.resize(32, 0x00);
	}

	std::vector<uint8_t> finishedData;
	finished.appendBytes(finishedData);

	std::vector<uint8_t> handshakeMessage;
	TLSUtil::appendUInt8(handshakeMessage, static_cast<uint8_t>(TLSHandshakeType::FINISHED));
	TLSUtil::appendUInt24(handshakeMessage, static_cast<uint32_t>(finishedData.size()));
	TLSUtil::appendVector(handshakeMessage, finishedData);

	TLSUtil::SendRecord(sock, TLSContentType::HANDSHAKE, TLSVersion::TLS_1_2, handshakeMessage);
	handshakeMessages.push_back(handshakeMessage);
}

// ============================================================================
// Process Functions with TLS 1.3 Cryptographic Derivation
// ============================================================================

//void HandshakeHandler::processClientHello(const TLSClientHello& clientHello) {
//	// Store client random
//	std::memcpy(negotiationData.clientRandom, clientHello.random, 32);
//	negotiationData.version = clientHello.version;
//
//	// Select cipher suite (server preference)
//	if (!clientHello.cipherSuites.empty()) {
//		negotiationData.selectCipherSuite(clientHello.cipherSuites);
//	}
//
//	// Extract key share
//	TLSNamedGroup selectedGroup = TLSNamedGroup::secp256r1;
//	auto clientKeyShare = ExtractKeyShareFromExtensions(clientHello.extensions, selectedGroup);
//	negotiationData.namedGroup = selectedGroup;
//
//	// Perform ECDH key agreement
//	try {
//		KeyShare ks(negotiationData.namedGroup);
//		negotiationData.sharedSecret = ks.deriveSharedSecret(clientKeyShare);
//	}
//	catch (...) {
//		negotiationData.sharedSecret.resize(32, 0x00);
//	}
//
//	// Derive handshake secret using TLS 1.3 key schedule
//	try {
//		LPCWSTR hashAlg = GetHashAlgorithmName(negotiationData.cipherSuite);
//		TLS13KeySchedule schedule(hashAlg);
//
//		// PSK = 0 for non-PSK mode
//		DWORD hashLen = (wcscmp(hashAlg, L"SHA384") == 0) ? 48 : 32;
//		std::vector<BYTE> zero(hashLen, 0);
//		schedule.makeEarlySecret(zero);
//		schedule.makeHandshakeSecret(negotiationData.sharedSecret);
//
//		// Calculate transcript hash for deriving traffic secrets
//		auto transcriptHash = CalculateTranscriptHash(handshakeMessages, negotiationData.cipherSuite);
//
//		// Derive handshake traffic secrets
//		negotiationData.clientHsTrafficSecret = schedule.deriveSecret(
//			schedule.handshakeSecret,
//			"c hs traffic",
//			transcriptHash);
//
//		negotiationData.serverHsTrafficSecret = schedule.deriveSecret(
//			schedule.handshakeSecret,
//			"s hs traffic",
//			transcriptHash);
//
//		// Initialize cipher keys and IVs (placeholders)
//		negotiationData.clientKey.resize(16, 0x00);
//		negotiationData.serverKey.resize(16, 0x00);
//		negotiationData.clientIV.resize(12, 0x00);
//		negotiationData.serverIV.resize(12, 0x00);
//
//		negotiationData.handshakeSecret = schedule.handshakeSecret;
//		schedule.makeMasterSecret();
//		negotiationData.masterSecret = schedule.masterSecret;
//
//	}
//	catch (...) {
//		// Fallback: initialize with zeros
//		size_t keyLen = (negotiationData.cipherSuite == TLSCipherSuite::TLS_AES_128_GCM_SHA256) ? 16 : 32;
//		negotiationData.clientKey.resize(keyLen, 0x00);
//		negotiationData.serverKey.resize(keyLen, 0x00);
//		negotiationData.clientIV.resize(12, 0x00);
//		negotiationData.serverIV.resize(12, 0x00);
//	}
//
//	// Extract signature algorithms
//	for (const auto& ext : clientHello.extensions) {
//		if (ext->getType() == TLSExtensionType::SignatureAlgorithms) {
//			auto sigAlgsExt = dynamic_cast<SignatureAlgorithmsExtension*>(ext.get());
//			if (sigAlgsExt && !sigAlgsExt->signatureSchemes.empty()) {
//				negotiationData.signatureScheme = sigAlgsExt->signatureSchemes[0];
//			}
//		}
//	}
//}

void HandshakeHandler::processClientHello(const TLSClientHello& clientHello)
{
	//--------------------------------------------------------------------
	// 1. Store ClientHello fields
	//--------------------------------------------------------------------
	memcpy(negotiationData.clientRandom, clientHello.random, 32);
	negotiationData.version = clientHello.version;

	//--------------------------------------------------------------------
	// 2. Cipher suite selection
	//--------------------------------------------------------------------
	if (clientHello.cipherSuites.empty())
		throw std::runtime_error("No cipher suites offered");

	negotiationData.selectCipherSuite(clientHello.cipherSuites);

	//--------------------------------------------------------------------
	// 3. Parse KeyShare from extensions
	//--------------------------------------------------------------------
	TLSNamedGroup selectedGroup = TLSNamedGroup::secp256r1; // You may extend later
	std::vector<uint8_t> clientKeyShare =
		ExtractKeyShareFromExtensions(clientHello.extensions, selectedGroup);

	if (clientKeyShare.empty())
		throw std::runtime_error("Missing KeyShare extension");

	negotiationData.namedGroup = selectedGroup;

	//--------------------------------------------------------------------
	// 4. Generate server key pair & compute shared secret
	//--------------------------------------------------------------------  // important
	keyShare = std::make_unique<KeyShare>(negotiationData.namedGroup);
	negotiationData.sharedSecret = keyShare->deriveSharedSecret(clientKeyShare);

	//--------------------------------------------------------------------
	// 5. Transcript hash up to ClientHello
	//--------------------------------------------------------------------
	/*handshakeMessages.push_back(clientHello.serialize());
	auto transcriptHash = CalculateTranscriptHash(handshakeMessages,
		negotiationData.cipherSuite);*/

	//--------------------------------------------------------------------
	// 6. TLS 1.3 Key Schedule Initialization
	//--------------------------------------------------------------------
	LPCWSTR hashAlgName = GetHashAlgorithmName(negotiationData.cipherSuite);
	keySchedule = std::make_unique< TLS13KeySchedule>(hashAlgName);

	const size_t hashLen =
		(wcscmp(hashAlgName, L"SHA384") == 0) ? 48 : 32;

	std::vector<uint8_t> zero(hashLen, 0);

	// early_secret = HKDF-Extract(0, zeros)
	keySchedule->makeEarlySecret(zero);

	// handshake_secret = HKDF-Extract(early_secret, ECDH shared secret)
	keySchedule->makeHandshakeSecret(negotiationData.sharedSecret);

	//--------------------------------------------------------------------
	// 7. Derive handshake traffic secrets
	//--------------------------------------------------------------------
	const size_t keyLen = (negotiationData.cipherSuite ==
		TLSCipherSuite::TLS_AES_256_CCM_SHA384) || (negotiationData.cipherSuite ==
			TLSCipherSuite::TLS_AES_256_GCM_SHA384)
		? 48 : 32;
	negotiationData.clientHsTrafficSecret = keySchedule->deriveSecret(
		keySchedule->handshakeSecret, "c hs traffic", keyLen);

	negotiationData.serverHsTrafficSecret = keySchedule->deriveSecret(
		keySchedule->handshakeSecret, "s hs traffic", keyLen);

	//--------------------------------------------------------------------
	// 8. Derive handshake AEAD keys & IVs
	//--------------------------------------------------------------------
	
	size_t aesKeyLen = (negotiationData.cipherSuite == TLSCipherSuite::TLS_AES_256_GCM_SHA384 ||
		negotiationData.cipherSuite == TLSCipherSuite::TLS_AES_256_CCM_SHA384)
		? 32 : 16;

	negotiationData.clientKey = keySchedule->deriveSecret(negotiationData.clientHsTrafficSecret, "key", aesKeyLen);

	negotiationData.serverKey = keySchedule->deriveSecret(negotiationData.serverHsTrafficSecret, "key", aesKeyLen);

	negotiationData.clientIV = keySchedule->deriveSecret(negotiationData.clientHsTrafficSecret, "iv", 12);

	negotiationData.serverIV = keySchedule->deriveSecret(negotiationData.serverHsTrafficSecret, "iv", 12);
	

	//--------------------------------------------------------------------
	// 9. Parse SignatureAlgorithms (used later in CertificateVerify)
	//--------------------------------------------------------------------
	for (const auto& ext : clientHello.extensions)
	{
		if (ext->getType() == TLSExtensionType::SignatureAlgorithms)
		{
			auto* e = dynamic_cast<SignatureAlgorithmsExtension*>(ext.get());
			if (e && !e->signatureSchemes.empty())
				negotiationData.signatureScheme = e->signatureSchemes[0];
		}
	}
}


//void HandshakeHandler::processServerHello(const TLSServerHello& serverHello) {
//	// Store server random and cipher suite
//	std::memcpy(negotiationData.serverRandom, serverHello.random, 32);
//	negotiationData.cipherSuite = serverHello.selectedCipherSuite;
//	negotiationData.version = TLSVersion::TLS_1_3;
//
//	// Extract server key share
//	std::vector<uint8_t> serverKeyShare;
//	for (const auto& ext : serverHello.extensions) {
//		if (ext->getType() == TLSExtensionType::KeyShare) {
//			auto keyShareExt = dynamic_cast<KeyShareServerExtension*>(ext.get());
//			if (keyShareExt) {
//				serverKeyShare = keyShareExt->keyShare.keyExchangeData;
//				negotiationData.namedGroup = keyShareExt->keyShare.group;
//			}
//		}
//	}
//
//	// Perform ECDH key agreement
//	try {
//		KeyShare ks(negotiationData.namedGroup);
//		negotiationData.sharedSecret = ks.deriveSharedSecret(serverKeyShare);
//	} catch (...) {
//		negotiationData.sharedSecret.resize(32, 0x00);
//	}
//
//	// Derive handshake secret using TLS 1.3 key schedule
//	try {
//		LPCWSTR hashAlg = GetHashAlgorithmName(negotiationData.cipherSuite);
//		TLS13KeySchedule schedule(hashAlg);
//		
//		// PSK = 0 for non-PSK mode
//		DWORD hashLen = (wcscmp(hashAlg, L"SHA384") == 0) ? 48 : 32;
//		std::vector<BYTE> zero(hashLen, 0);
//		schedule.makeEarlySecret(zero);
//		schedule.makeHandshakeSecret(negotiationData.sharedSecret);
//		
//		// Calculate transcript hash for deriving traffic secrets
//		auto transcriptHash = CalculateTranscriptHash(handshakeMessages, negotiationData.cipherSuite);
//		
//		// Derive handshake traffic secrets
//		negotiationData.clientHsTrafficSecret = schedule.deriveSecret(
//			schedule.handshakeSecret,
//			"c hs traffic",
//			transcriptHash);
//		
//		negotiationData.serverHsTrafficSecret = schedule.deriveSecret(
//			schedule.handshakeSecret,
//			"s hs traffic",
//			transcriptHash);
//		
//		// Initialize cipher keys and IVs (placeholders)
//		negotiationData.clientKey.resize(16, 0x00);
//		negotiationData.serverKey.resize(16, 0x00);
//		negotiationData.clientIV.resize(12, 0x00);
//		negotiationData.serverIV.resize(12, 0x00);
//		
//		negotiationData.handshakeSecret = schedule.handshakeSecret;
//		schedule.makeMasterSecret();
//		negotiationData.masterSecret = schedule.masterSecret;
//		
//	} catch (...) {
//		// Fallback: initialize with zeros
//		size_t keyLen = (negotiationData.cipherSuite == TLSCipherSuite::TLS_AES_128_GCM_SHA256) ? 16 : 32;
//		negotiationData.clientKey.resize(keyLen, 0x00);
//		negotiationData.serverKey.resize(keyLen, 0x00);
//		negotiationData.clientIV.resize(12, 0x00);
//		negotiationData.serverIV.resize(12, 0x00);
//	}
//}

void HandshakeHandler::processServerHello(const TLSServerHello& serverHello)
{
	//--------------------------------------------------------------------
	// 1. Store ServerHello parameters
	//--------------------------------------------------------------------
	memcpy(negotiationData.serverRandom, serverHello.random, 32);
	negotiationData.cipherSuite = serverHello.selectedCipherSuite;
	negotiationData.version = TLSVersion::TLS_1_3;

	//--------------------------------------------------------------------
	// 2. Extract KeyShare from ServerHello
	//--------------------------------------------------------------------
	std::vector<uint8_t> serverKeyShare;
		for (const auto& ext : serverHello.extensions) {
			if (ext->getType() == TLSExtensionType::KeyShare) {
				auto keyShareExt = dynamic_cast<KeyShareServerExtension*>(ext.get());
				if (keyShareExt) {
					serverKeyShare = keyShareExt->keyShare.keyExchangeData;
					negotiationData.namedGroup = keyShareExt->keyShare.group;
				}
			}
		}
	//std::vector<uint8_t> serverKeyShare;
	//TLSNamedGroup namedGroup = TLSNamedGroup::secp256r1;

	/*for (const auto& ext : serverHello.extensions)
	{
		if (ext->getType() == TLSExtensionType::KeyShare)
		{
			auto* ks = dynamic_cast<KeyShareServerExtension*>(ext.get());
			if (!ks)
				throw std::runtime_error("Invalid KeyShare extension");

			serverKeyShare = ks->keyShare.keyExchangeData;
			namedGroup = ks->keyShare.group;
		}
	}*/

	//if (namedGroup == TLSNamedGroup::unknown)
	//	throw std::runtime_error("Missing KeyShare in ServerHello");

	if (serverKeyShare.empty())
		throw std::runtime_error("Empty server key share");

	//negotiationData.namedGroup = namedGroup;

	//--------------------------------------------------------------------
	// 3. Perform ECDH (using the client's own ephemeral keypair)
	//--------------------------------------------------------------------
	try
	{
		// YOU MUST have generated a client KeyShare during ClientHello!
		// negotiationData.clientKeyShareInstance must hold your private key

		negotiationData.sharedSecret = keyShare->deriveSharedSecret(serverKeyShare);
	}
	catch (...)
	{
		throw std::runtime_error("ECDH failure");
	}

	//--------------------------------------------------------------------
	// 4. Append ServerHello to transcript BEFORE deriving traffic secrets
	//--------------------------------------------------------------------
	/*handshakeMessages.push_back(serverHello.serialize());

	std::vector<uint8_t> transcriptHash =
		CalculateTranscriptHash(handshakeMessages, negotiationData.cipherSuite);*/

	//--------------------------------------------------------------------
	// 5. Initialize the TLS 1.3 Key Schedule
	//--------------------------------------------------------------------
	LPCWSTR hashAlgName = GetHashAlgorithmName(negotiationData.cipherSuite);
	keySchedule = std::make_unique<TLS13KeySchedule>(hashAlgName);

	size_t hashLen = (wcscmp(hashAlgName, L"SHA384") == 0) ? 48 : 32;

	std::vector<uint8_t> zero(hashLen, 0);

	// early_secret = HKDF-Extract(0, zeros)
	keySchedule->makeEarlySecret(zero);

	// handshake_secret = HKDF-Extract(early_secret, shared_secret)
	keySchedule->makeHandshakeSecret(negotiationData.sharedSecret);

	//--------------------------------------------------------------------
	// 6. Derive handshake traffic secrets
	//--------------------------------------------------------------------

	const size_t keyLen = (negotiationData.cipherSuite ==
		TLSCipherSuite::TLS_AES_256_CCM_SHA384) || (negotiationData.cipherSuite ==
			TLSCipherSuite::TLS_AES_256_GCM_SHA384)
		? 48 : 32;


	negotiationData.clientHsTrafficSecret = keySchedule->deriveSecret(
		keySchedule->handshakeSecret, "c hs traffic", keyLen);

	negotiationData.serverHsTrafficSecret = keySchedule->deriveSecret(
		keySchedule->handshakeSecret, "s hs traffic", keyLen);

	//--------------------------------------------------------------------
	// 7. Derive handshake *keys* and *IVs* (instead of zeros)
	//--------------------------------------------------------------------

	size_t aesKeyLen = (negotiationData.cipherSuite == TLSCipherSuite::TLS_AES_256_GCM_SHA384 ||
		negotiationData.cipherSuite == TLSCipherSuite::TLS_AES_256_CCM_SHA384)
		? 32 : 16;

	negotiationData.clientKey = keySchedule->deriveSecret(negotiationData.clientHsTrafficSecret, "key", aesKeyLen);

	negotiationData.serverKey = keySchedule->deriveSecret(negotiationData.serverHsTrafficSecret, "key", aesKeyLen);

	negotiationData.clientIV = keySchedule->deriveSecret(negotiationData.clientHsTrafficSecret, "iv", 12);

	negotiationData.serverIV = keySchedule->deriveSecret(negotiationData.serverHsTrafficSecret, "iv", 12);


	//--------------------------------------------------------------------
	// 8. Store handshake secret (for later CertificateVerify)
	//--------------------------------------------------------------------
	negotiationData.handshakeSecret = keySchedule->handshakeSecret;

	// DO NOT derive master_secret yet!
	// That must wait until Client Finished.
}


void HandshakeHandler::processEncryptedExtensions(const TLSEncryptedExtensions& encExt) {
	// Process extensions if any
	for (const auto& ext : encExt.extensions) {
		if (ext->getType() == TLSExtensionType::SNI) {
			// Process SNI if needed
		} else if (ext->getType() == TLSExtensionType::ALPN) {
			// Process ALPN if needed
		}
	}
}

void HandshakeHandler::processCertificate(const TLSCertificate& certificate) {
	// Load and validate certificate using CertificateHandler
	try {
		// Initialize CA certificates from folder
		CertificateHandler::LoadCAFolderCertificates();
		
		// In real implementation, would parse certificate from TLSCertificate message
		// For now, just validate that CA store is ready
	} catch (...) {
		// Continue without CA validation if not available
	}
}

void HandshakeHandler::processCertificateVerify(const TLSCertificateVerify& cv) {
	// Store signature scheme for later use
	negotiationData.signatureScheme = cv.scheme;
	
	// In real implementation:
	// 1. Build signature context from transcript
	// 2. Verify signature using certificate public key
	// 3. Validate signature scheme matches certificate
}

void HandshakeHandler::processCertificateRequest(const TLSCertificateRequest& cr) {
	// Client will need to provide certificate in response
	// Store certificate types for later reference
}

void HandshakeHandler::processFinished(const TLSFinished& finished) {
	// Verify Finished MAC using TLS 1.3 key schedule
	try {
		LPCWSTR hashAlg = GetHashAlgorithmName(negotiationData.cipherSuite);
		HKDF hkdf(hashAlg);
		
		// Use appropriate traffic secret
		const auto& trafficSecret = isClient ? 
			negotiationData.clientHsTrafficSecret : 
			negotiationData.serverHsTrafficSecret;
		
		// Derive finished_key
		auto finishedKey = hkdf.ExpandLabel(
			trafficSecret,
			"finished",
			{},
			hkdf.hashLength());
		
		// Calculate transcript hash (excluding Finished message)
		auto transcriptHash = CalculateTranscriptHash(handshakeMessages, negotiationData.cipherSuite);
		
		// Compute expected verify_data
		std::unique_ptr<HashAlgorithm> hash(HashAlgorithm::Create(negotiationData.cipherSuite));
		if (hash) {
			auto expectedVerifyData = hash->HMAC(finishedKey, transcriptHash);
			
			// Compare with received verify_data
			if (expectedVerifyData == finished.verifyData) {
				// Verification successful
				return;
			}
		}
	} catch (...) {
		// Error during verification
	}
}

void HandshakeHandler::receiveHandshakeHeaders() {
	// Placeholder for receiving handshake headers from network
}

TLSHandshakeProcessResult HandshakeHandler::processHandshakeMessage(const std::vector<uint8_t>& message) {
	if (message.size() < 4) {
		return TLSHandshakeProcessResult::FAILURE;
	}

	TLSHandshakeHeader header;
	header.fromBytes(message);

	// Store message for transcript hash
	handshakeMessages.push_back(message);

	std::vector<uint8_t> handshakePayload{ message.begin() + 4, message.end() };

	if (isClient) {
		switch (clientState) {
			case TLSClientStateMachineState::WAITING_FOR_SERVER_HELLO:
				if (header.type == TLSHandshakeType::SERVER_HELLO) {
					TLSServerHello serverHello;
					serverHello.fromBytes(handshakePayload);
					processServerHello(serverHello);
					clientState = TLSClientStateMachineState::WAITING_FOR_ENCRYPTED_EXTENSIONS;
					return TLSHandshakeProcessResult::CONTINUE;
				}
				break;

			case TLSClientStateMachineState::WAITING_FOR_ENCRYPTED_EXTENSIONS:
				if (header.type == TLSHandshakeType::ENCRYPTED_EXTENSIONS) {
					TLSEncryptedExtensions encExt;
					encExt.fromBytes(handshakePayload);
					processEncryptedExtensions(encExt);
					clientState = TLSClientStateMachineState::WAITING_FOR_CERTIFICATE_OR_CERTIFICATE_REQUEST;
					return TLSHandshakeProcessResult::CONTINUE;
				}
				break;

			case TLSClientStateMachineState::WAITING_FOR_CERTIFICATE_OR_CERTIFICATE_REQUEST:
				if (header.type == TLSHandshakeType::CERTIFICATE_REQUEST) {
					TLSCertificateRequest certReq;
					certReq.fromBytes(handshakePayload);
					processCertificateRequest(certReq);
					clientState = TLSClientStateMachineState::WAITING_FOR_CERTIFICATE;
					return TLSHandshakeProcessResult::CONTINUE;
				} else if (header.type == TLSHandshakeType::CERTIFICATE) {
					TLSCertificate cert;
					cert.fromBytes(handshakePayload);
					processCertificate(cert);
					clientState = TLSClientStateMachineState::WAITING_FOR_CERTIFICATE_VERIFY;
					return TLSHandshakeProcessResult::CONTINUE;
				}
				break;

			case TLSClientStateMachineState::WAITING_FOR_CERTIFICATE:
				if (header.type == TLSHandshakeType::CERTIFICATE) {
					TLSCertificate cert;
					cert.fromBytes(handshakePayload);
					processCertificate(cert);
					clientState = TLSClientStateMachineState::WAITING_FOR_CERTIFICATE_VERIFY;
					return TLSHandshakeProcessResult::CONTINUE;
				}
				break;

			case TLSClientStateMachineState::WAITING_FOR_CERTIFICATE_VERIFY:
				if (header.type == TLSHandshakeType::CERTIFICATE_VERIFY) {
					TLSCertificateVerify certVerify;
					certVerify.fromBytes(handshakePayload);
					processCertificateVerify(certVerify);
					clientState = TLSClientStateMachineState::WAITING_FOR_FINISHED;
					return TLSHandshakeProcessResult::CONTINUE;
				}
				break;

			case TLSClientStateMachineState::WAITING_FOR_FINISHED:
				if (header.type == TLSHandshakeType::FINISHED) {
					TLSFinished finished;
					finished.fromBytes(handshakePayload);
					processFinished(finished);
					sendFinished();
					clientState = TLSClientStateMachineState::APPLICATION_DATA;
					return TLSHandshakeProcessResult::COMPLETE;
				}
				break;
		}
	} else {
		switch (serverState) {
			case TLSServerStateMachineState::WAITING_FOR_CLIENT_HELLO:
				if (header.type == TLSHandshakeType::CLIENT_HELLO) {
					TLSClientHello clientHello;
					clientHello.fromBytes(handshakePayload);  // Skip header
					processClientHello(clientHello);
					
					sendServerHello();
					sendEncryptedExtensions();
					sendCertificate();
					sendCertificateVerify();
					sendFinished();
					
					serverState = TLSServerStateMachineState::WAITING_FOR_FINISHED;
					return TLSHandshakeProcessResult::CONTINUE;
				}
				break;

			case TLSServerStateMachineState::WAITING_FOR_FINISHED:
				if (header.type == TLSHandshakeType::FINISHED) {
					TLSFinished finished;
					finished.fromBytes(handshakePayload);
					processFinished(finished);
					serverState = TLSServerStateMachineState::APPLICATION_DATA;
					return TLSHandshakeProcessResult::COMPLETE;
				}
				break;

			default:
				break;
		}
	}

	return TLSHandshakeProcessResult::FAILURE;
}

const HandshakeNegotiationData& HandshakeHandler::getNegotiationData() {
	keySchedule->makeMasterSecret();
	negotiationData.masterSecret = keySchedule->masterSecret;
	return negotiationData;
}

