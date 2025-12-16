#pragma once

#include <vector>
#include <memory>
#include <WinSock2.h>

#include "enums.h"
#include "extensions.h"
#include "securityParameters.h"
#include "handshakeNegotiationData.h"

class TLSHandshakeHeader {
	public:
	TLSHandshakeType type;
	uint32_t length; // 3 bytes in actual protocol, using 4 bytes for convenience
	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

class TLSClientHello {
public:
	TLSVersion version;
	uint8_t random[32];
	std::vector<TLSCipherSuite> cipherSuites;
	std::vector<std::unique_ptr<Extension>> extensions;


	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// SERVER_HELLO handshake message
class TLSServerHello {
public:
	TLSVersion version;
	uint8_t random[32];
	TLSCipherSuite selectedCipherSuite;
	std::vector<std::unique_ptr<Extension>> extensions;

	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// FINISHED handshake message
class TLSFinished {
public:
	std::vector<uint8_t> verifyData;

	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// EARLY_DATA_END handshake message
class TLSEarlyDataEnd {
public:
	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// NEW_SESSION_TICKET handshake message
class TLSNewSessionTicket {
public:
	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// ENCRYPTED_EXTENSIONS handshake message
class TLSEncryptedExtensions {
public:
	std::vector<std::unique_ptr<Extension>> extensions;

	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// CERTIFICATE handshake message
class TLSCertificate {
public:
	std::vector<uint8_t> certBytes;
	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// CERTIFICATE_REQUEST handshake message
class TLSCertificateRequest {
public:
	uint8_t certificateTypesLength;

	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// KEY_UPDATE handshake message
class TLSKeyUpdate {
public:
	uint8_t updateRequested;

	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// MESSAGE_HASH handshake message
class TLSMessageHash {
public:
	uint8_t hash[32];

	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

// CERTIFICATE_VERIFY handshake message
class TLSCertificateVerify {
public:
	TLSSignatureScheme scheme;
	std::vector<uint8_t> signature;

	void appendBytes(std::vector<uint8_t>&) const ;
	void fromBytes(const std::vector<uint8_t>&) ;
};

class HandshakeHandler {
	SOCKET sock;
	bool isClient{ false };
	std::unique_ptr<KeyShare> keyShare;
	std::unique_ptr<TLS13KeySchedule> keySchedule;
	union {
		TLSClientStateMachineState clientState;
		TLSServerStateMachineState serverState;
	};

	HandshakeNegotiationData negotiationData;
	std::vector<std::vector<uint8_t>> handshakeMessages;  // For transcript hash calculation

	void sendFinished();
	void processFinished(const TLSFinished&);
	void sendCertificate();
	void sendCertificateVerify();
	void sendCertificateRequest();
	void processCertificate(const TLSCertificate& certificate);
	void processCertificateVerify(const TLSCertificateVerify& cv);
	void processCertificateRequest(const TLSCertificateRequest& cr);
	
	void sendClientHello();
	void processServerHello(const TLSServerHello& serverHello);
	void processEncryptedExtensions(const TLSEncryptedExtensions&);

	void sendServerHello();
	void processClientHello(const TLSClientHello& clientHello);
	void sendEncryptedExtensions();
	void receiveHandshakeHeaders();

	HandshakeHandler(SOCKET sock, bool isClient);

public:
	static HandshakeHandler* Create(SOCKET sock, bool isClient);
	
	TLSHandshakeProcessResult processHandshakeMessage(const std::vector<uint8_t>& message);
	const HandshakeNegotiationData& getNegotiationData();
	
	~HandshakeHandler();
};