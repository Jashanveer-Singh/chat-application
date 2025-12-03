#include "pch.h"

#include "tls.h"
#include "handshake.h"
#include "util.h"
#include <stdexcept>
#include <iostream>

using std::string_literals::operator""s;

TLSChannel::TLSChannel(SOCKET socket)
	: socket(socket), state(TLSConnectionState::HANDSHAKING),
	  encryptCipher(nullptr), decryptCipher(nullptr) {
}

TLSChannel* TLSChannel::Create(SOCKET socket, bool isClient) {
	if (socket == INVALID_SOCKET) {
		return nullptr;
	}
	
	TLSChannel* channel = new TLSChannel(socket);
	channel->handshake(isClient);
	
	if (channel->state != TLSConnectionState::APPLICATION_DATA) {
		delete channel;
		return nullptr;
	}
	
	return channel;
}

TLSChannel::~TLSChannel() {
	close();
}

void TLSChannel::handshake(bool isClient) {
	HandshakeHandler* handshakeHandler = HandshakeHandler::Create(socket, isClient);
	if (!handshakeHandler) {
		state = TLSConnectionState::CLOSED;
		return;
	}

	while (true) {
		TLSHeader header = receiveRecordHeaders();
		if (header.type != TLSContentType::HANDSHAKE || header.type == TLSContentType::INVALID) {
			delete handshakeHandler;
			close();
			return;
		}

		std::vector<uint8_t> messageBuffer;
		messageBuffer.resize(header.length);

		TLSUtil::readFromSocket(socket, messageBuffer);

		switch (handshakeHandler->processHandshakeMessage(messageBuffer)) {
		case TLSHandshakeProcessResult::CONTINUE:
			continue;
		case TLSHandshakeProcessResult::FAILURE:
			state = TLSConnectionState::CLOSED;
			delete handshakeHandler;
			return;
		case TLSHandshakeProcessResult::COMPLETE: {
			const HandshakeNegotiationData& data = handshakeHandler->getNegotiationData();
			if (isClient) {
			encryptCipher.reset(AEADCipher::Create(
				data.cipherSuite,
				data.clientKey,
				data.clientIV));

			decryptCipher.reset(AEADCipher::Create(
				data.cipherSuite,
				data.serverKey,
				data.serverIV));
		}
		else {
			encryptCipher.reset(AEADCipher::Create(
				data.cipherSuite,
				data.serverKey,
				data.serverIV));
			decryptCipher.reset(AEADCipher::Create(
				data.cipherSuite,
				data.clientKey,
				data.clientIV));
		}
				if (!encryptCipher || !decryptCipher) {
				state = TLSConnectionState::CLOSED;
				delete handshakeHandler;
				return;
			}
			
			state = TLSConnectionState::APPLICATION_DATA;
			delete handshakeHandler;
			return;
		}
		}
	}
}

void TLSChannel::close() {
	if (state != TLSConnectionState::CLOSED) {
		sendAlert(TLSAlertLevel::WARNING, TLSAlertDescription::CLOSE_NOTIFY);
		state = TLSConnectionState::CLOSED;
	}
}

std::string TLSChannel::receive() {
	if (state != TLSConnectionState::APPLICATION_DATA) {
		return ""s;
	}

	while (true) {
		TLSHeader header = receiveRecordHeaders();
		std::vector<uint8_t> messageBuffer;
		messageBuffer.resize(header.length);

		TLSUtil::readFromSocket(socket, messageBuffer);

		switch (header.type) {
		case TLSContentType::APPLICATION_DATA: {
			if (!decryptCipher) {
				return ""s;
			}
			
			std::vector<uint8_t> aad;
			TLSUtil::appendUInt8(aad, (uint8_t)TLSContentType::APPLICATION_DATA);
			TLSUtil::appendUInt16(aad, static_cast<uint16_t>(TLSVersion::TLS_1_2));
			TLSUtil::appendUInt16(aad, static_cast<uint16_t>(messageBuffer.size()));
			std::cerr << "cout messageBuffer.size(): " << messageBuffer.size() << std::endl;
			
			std::vector<uint8_t> plaintext;
				plaintext = decryptCipher->Decrypt(messageBuffer, aad);
			if (plaintext.size() == 0) {
				return ""s;
			}
			
			ApplicationDataFragment appDataFragment;
			appDataFragment.fromBytes(plaintext);
			return TLSUtil::bytesToString(appDataFragment.getData());
		}

		case TLSContentType::ALERT: {
			AlertFragment alertFragment;
			alertFragment.fromBytes(messageBuffer);
			if (alertFragment.getDescription() == TLSAlertDescription::CLOSE_NOTIFY) {
				state = TLSConnectionState::CLOSED;
			}
			continue;
		}

		case TLSContentType::CHANGE_CIPHER_SPEC:
			continue;

		case TLSContentType::HANDSHAKE:
			state = TLSConnectionState::CLOSED;
			close();
			return ""s;

		default:
			return ""s;
		}
	}
}

void TLSChannel::send(const std::string& buffer) {
	if (state != TLSConnectionState::APPLICATION_DATA || !encryptCipher) {
		return;
	}

	std::vector<uint8_t> data = TLSUtil::stringToBytes(buffer);
	sendApplicationData(data);
}

void TLSChannel::sendApplicationData(const std::vector<uint8_t>& data) {
	ApplicationDataFragment appDataFragment(data);
	
	std::vector<uint8_t> fragmentBytes;
	appDataFragment.appendBytes(fragmentBytes);
	
	std::vector<uint8_t> aad;
	TLSUtil::appendUInt8(aad, (uint8_t)TLSContentType::APPLICATION_DATA);
	TLSUtil::appendUInt16(aad, static_cast<uint16_t>(TLSVersion::TLS_1_2));
	TLSUtil::appendUInt16(aad, static_cast<uint16_t>(fragmentBytes.size() + 16));
	std::cerr << "cout fragmentBytes.size()+16: " << fragmentBytes.size() + 16 << std::endl;
	
	std::vector<uint8_t> ciphertext;
		ciphertext = encryptCipher->Encrypt(fragmentBytes, aad);
	if (ciphertext.size() == 0) {
		return;
	}
	
	TLSUtil::SendRecord(socket, TLSContentType::APPLICATION_DATA, TLSVersion::TLS_1_2, ciphertext);
}

void TLSChannel::sendChangeCipherSpec() {
}

void TLSChannel::sendAlert(TLSAlertLevel level, TLSAlertDescription description) {
	AlertFragment alertFragment{ level, description };

	std::vector<uint8_t> fragment;
	alertFragment.appendBytes(fragment);

	TLSUtil::SendRecord(socket, TLSContentType::ALERT, TLSVersion::TLS_1_2, fragment);
}

TLSHeader TLSChannel::receiveRecordHeaders() {
	std::vector<uint8_t> headerData(TLSRecordHeaderSize);
	TLSUtil::readFromSocket(socket, headerData);

	TLSHeader header;
	header.fromBytes(headerData);

	return header;
}