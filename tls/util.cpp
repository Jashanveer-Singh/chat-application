#include "pch.h"
#include "util.h"
#include "record.h"

namespace TLSUtil {
	void readFromSocket(SOCKET sock, std::vector<uint8_t>& buffer) {
		size_t receivedData = 0;
		while (receivedData < buffer.size()) {
			int received = recv(sock, reinterpret_cast<char*>(buffer.data() + receivedData), 
				(int)(buffer.size() - receivedData), 0);
			if (received > 0) {
				receivedData += received;
			} else {
				break;
			}
		}
	}

	void sendToSocket(SOCKET sock, std::vector<uint8_t>& buffer) {
		size_t sentData = 0;
		while (sentData < buffer.size()) {
			int result = send(sock, reinterpret_cast<const char*>(buffer.data() + sentData), 
				(int)(buffer.size() - sentData), 0);
			
			if (result == SOCKET_ERROR || result == 0) {
				break;
			}
			sentData += result;
		}
	}

	void SendRecord(SOCKET sock, TLSContentType type, TLSVersion version, const std::vector<uint8_t>& fragmentBuffer) {
		TLSHeader header;
		header.type = type;
		header.legacyVersion = version;
		header.length = static_cast<uint16_t>(fragmentBuffer.size());

		std::vector<uint8_t> recordBytes;
		header.appendBytes(recordBytes);
		appendVector(recordBytes, fragmentBuffer);
		sendToSocket(sock, recordBytes);
	}
}
