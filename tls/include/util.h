#pragma once
#include <cstdint>
#include <vector>
#include <string>
#include <stdexcept>
#include <algorithm>
#include <winsock2.h>
#include "enums.h"

namespace TLSUtil {

	inline bool isValidTLSVersion(TLSVersion version) {
		return version == TLSVersion::TLS_1_0 ||
			   version == TLSVersion::TLS_1_1 ||
			   version == TLSVersion::TLS_1_2 ||
			   version == TLSVersion::TLS_1_3;
	}

	inline bool isValidTLSContentType(TLSContentType type) {
		return type == TLSContentType::CHANGE_CIPHER_SPEC ||
			   type == TLSContentType::ALERT ||
			   type == TLSContentType::HANDSHAKE ||
			   type == TLSContentType::APPLICATION_DATA;
	}
	inline bool isValidTLSHandshakeType(TLSHandshakeType type) {
		return type == TLSHandshakeType::CLIENT_HELLO ||
			   type == TLSHandshakeType::SERVER_HELLO ||
			   type == TLSHandshakeType::NEW_SESSION_TICKET ||
			   type == TLSHandshakeType::END_OF_EARLY_DATA ||
			   type == TLSHandshakeType::ENCRYPTED_EXTENSIONS ||
			   type == TLSHandshakeType::CERTIFICATE ||
			   type == TLSHandshakeType::CERTIFICATE_REQUEST ||
			   type == TLSHandshakeType::CERTIFICATE_VERIFY ||
			   type == TLSHandshakeType::FINISHED ||
			   type == TLSHandshakeType::KEY_UPDATE ||
			   type == TLSHandshakeType::MESSAGE_HASH;
	}

	inline bool isValidCipherSuite(TLSCipherSuite cipherSuite) {
		return TLSCipherSuite::TLS_AES_128_GCM_SHA256 <= cipherSuite &&
			cipherSuite <= TLSCipherSuite::TLS_AES_256_CCM_SHA384;
	}

	inline bool isValidExtensionType(TLSExtensionType extensionType) {
		
	}

	inline bool isValidSignatureAlgorithm(TLSSignatureScheme sigScheme) {

	}

	inline bool isValidNamedGroup(TLSNamedGroup namedGroup) {

	}

	// Byte conversion utilities
	inline void appendUInt8(std::vector<uint8_t>& buffer, uint8_t value) {
		buffer.push_back(value);
	}

	inline void appendUInt16(std::vector<uint8_t>& buffer, uint16_t value) {
		buffer.push_back(static_cast<uint8_t>(value >> 8));
		buffer.push_back(static_cast<uint8_t>(value & 0xFF));
	}

	inline void appendUInt24(std::vector<uint8_t>& buffer, uint32_t value) {
		buffer.push_back(static_cast<uint8_t>((value >> 16) & 0xFF));
		buffer.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
		buffer.push_back(static_cast<uint8_t>(value & 0xFF));
	}

	inline void appendUInt32(std::vector<uint8_t>& buffer, uint32_t value) {
		buffer.push_back(static_cast<uint8_t>(value >> 24));
		buffer.push_back(static_cast<uint8_t>((value >> 16) & 0xFF));
		buffer.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
		buffer.push_back(static_cast<uint8_t>(value & 0xFF));
	}

	inline void appendBytes(std::vector<uint8_t>& buffer, const uint8_t* data, size_t length) {
		buffer.insert(buffer.end(), data, data + length);
	}

	inline void appendVector(std::vector<uint8_t>& buffer, const std::vector<uint8_t>& data) {
		buffer.insert(buffer.end(), data.begin(), data.end());
	}

	// Read utilities
	inline uint8_t readUInt8(const std::vector<uint8_t>& buffer, size_t& offset) {
		if (offset >= buffer.size()) throw std::exception("Buffer underflow");
		return buffer[offset++];
	}

	inline uint16_t readUInt16(const std::vector<uint8_t>& buffer, size_t& offset) {
		if (offset + 2 > buffer.size()) throw std::exception("Buffer underflow");
		uint16_t value = (static_cast<uint16_t>(buffer[offset]) << 8) | 
						buffer[offset + 1];
		offset += 2;
		return value;
	}

	inline uint32_t readUInt24(const std::vector<uint8_t>& buffer, size_t& offset) {
		if (offset + 3 > buffer.size()) throw std::exception("Buffer underflow");
		uint32_t value = (static_cast<uint32_t>(buffer[offset]) << 16) |
						(static_cast<uint32_t>(buffer[offset + 1]) << 8) |
						buffer[offset + 2];
		offset += 3;
		return value;
	}

	inline uint32_t readUInt32(const std::vector<uint8_t>& buffer, size_t& offset) {
		if (offset + 4 > buffer.size()) throw std::exception("Buffer underflow");
		uint32_t value = (static_cast<uint32_t>(buffer[offset]) << 24) |
						(static_cast<uint32_t>(buffer[offset + 1]) << 16) |
						(static_cast<uint32_t>(buffer[offset + 2]) << 8) |
						buffer[offset + 3];
		offset += 4;
		return value;
	}

	inline std::vector<uint8_t> readBytes(const std::vector<uint8_t>& buffer, size_t& offset, size_t length) {
		if (offset + length > buffer.size()) throw std::exception("Buffer underflow");
		std::vector<uint8_t> result(buffer.begin() + offset, buffer.begin() + offset + length);
		offset += length;
		return result;
	}

	// Helper to convert bytes to string
	inline std::string bytesToString(const std::vector<uint8_t>& bytes) {
		return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
	}

	// Helper to convert string to bytes
	inline std::vector<uint8_t> stringToBytes(const std::string& str) {
		return std::vector<uint8_t>(str.begin(), str.end());
	}

	void readFromSocket(SOCKET sock, std::vector<uint8_t>& buffer);
	void sendToSocket(SOCKET sock, std::vector<uint8_t>& buffer);
	void SendRecord(SOCKET sock, TLSContentType type, TLSVersion version, const std::vector<uint8_t>& fragmentBuffer);
}