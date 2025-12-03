#pragma once
#include <cstdint>
#include <vector>
#include <string>
#include <winsock2.h>
#include <memory>

#include "record.h"
#include "handshakeNegotiationData.h"
#include "cipher.h"

class TLSChannel {
private:
	SOCKET socket;
	TLSConnectionState state;

	std::unique_ptr<AEADCipher> encryptCipher;
	std::unique_ptr<AEADCipher> decryptCipher;
	
	void handshake(bool isClient);
	TLSHeader receiveRecordHeaders();
	
	void sendAlert(TLSAlertLevel level, TLSAlertDescription description);
	void sendChangeCipherSpec();
	void sendApplicationData(const std::vector<uint8_t>& data);
	
	TLSChannel(SOCKET socket);

public:
	static TLSChannel* Create(SOCKET socket, bool isClient);
	
	void send(const std::string& data);
	std::string receive();
	void close();
	
	~TLSChannel();
};