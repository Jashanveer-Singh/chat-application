#pragma once

#include <vector>
#include <cstdint>
#include "enums.h"

struct HandshakeNegotiationData {
	TLSVersion version;
	TLSCipherSuite cipherSuite;
	TLSSignatureScheme signatureScheme;
	TLSNamedGroup namedGroup;
	
	uint8_t clientRandom[32];
	uint8_t serverRandom[32];
	
	std::vector<uint8_t> sharedSecret;
	std::vector<uint8_t> handshakeSecret;
	std::vector<uint8_t> masterSecret;
	
	std::vector<uint8_t> clientHsTrafficSecret;
	std::vector<uint8_t> serverHsTrafficSecret;
	//std::vector<uint8_t> clientAppTrafficSecret;
	//std::vector<uint8_t> serverAppTrafficSecret;
	
	std::vector<uint8_t> clientKey;
	std::vector<uint8_t> clientIV;
	std::vector<uint8_t> serverKey;
	std::vector<uint8_t> serverIV;

	void selectCipherSuite(const std::vector<TLSCipherSuite>&);
	void selectNamedGroup(const std::vector<TLSNamedGroup>&);
	void selectSignatureScheme(const std::vector<TLSSignatureScheme>&);
};
