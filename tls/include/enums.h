#pragma once
#include <cstdint>

enum class TLSVersion : uint16_t {
	SSL_3_0 = 0x0300,
	TLS_1_0 = 0x0301,
	TLS_1_1 = 0x0302,
	TLS_1_2 = 0x0303,
	TLS_1_3 = 0x0304
};

enum class TLSContentType : uint8_t {
	INVALID = 0,
	CHANGE_CIPHER_SPEC = 20,
	ALERT = 21,
	HANDSHAKE = 22,
	APPLICATION_DATA = 23
};

enum class TLSHandshakeType : uint8_t {
	CLIENT_HELLO = 1,  
	SERVER_HELLO = 2, 
	NEW_SESSION_TICKET = 4,
	END_OF_EARLY_DATA = 5,
	ENCRYPTED_EXTENSIONS = 8,
	CERTIFICATE = 11,
	CERTIFICATE_REQUEST = 13,
	CERTIFICATE_VERIFY = 15,
	FINISHED = 20,
	KEY_UPDATE = 24,
	MESSAGE_HASH = 254
};

enum class TLSAlertLevel : uint8_t {
	WARNING = 1,
	FATAL = 2
};

enum class TLSAlertDescription : uint8_t {
	CLOSE_NOTIFY = 0,
	UNEXPECTED_MESSAGE = 10,
	BAD_RECORD_MAC = 20,
	RECORD_OVERFLOW = 22,
	HANDSHAKE_FAILURE = 40,
	BAD_CERTIFICATE = 42,
	UNSUPPORTED_CERTIFICATE = 43,
	CERTIFICATE_REVOKED = 44,
	CERTIFICATE_EXPIRED = 45,
	CERTIFICATE_UNKNOWN = 46,
	ILLEGAL_PARAMETER = 47,
	UNKNOWN_CA = 48,
	ACCESS_DENIED = 49,
	DECODE_ERROR = 50,
	DECRYPT_ERROR = 51,
	PROTOCOL_VERSION = 70,
	INSUFFICIENT_SECURITY = 71,
	INTERNAL_ERROR = 80,
	INAPPROPRIATE_FALLBACK = 86,
	USER_CANCELED = 90,
	MISSING_EXTENSION = 109,
	NO_RENEGOTIATION = 100,
	UNSUPPORTED_EXTENSION = 110,
	UNRECOGNIZED_NAME = 112,
	BAD_CERTIFICATE_STATUS_RESPONSE = 113,
	UNKNOWN_PSK_IDENTITY = 115,
	CERTIFICATE_REQUIRED = 116,
	NO_APPLICATION_PROTOCOL = 120
};

enum class TLSCipherSuite : uint16_t {
	TLS_AES_128_GCM_SHA256 = 0x1301,
	TLS_AES_256_GCM_SHA384 = 0x1302,
	TLS_CHACHA20_POLY1305_SHA256 = 0x1303,
	TLS_AES_128_CCM_SHA256 = 0x1304,
	TLS_AES_256_CCM_SHA384 = 0x1305
};

enum class TLSExtensionType : uint16_t {
	SNI = 0x00,                    // Server Name Indication
	ALPN = 0x10,                   // Application-Layer Protocol Negotiation
	/**/KeyShare = 0x33,               // Key Share
	SupportedGroups = 0x0A,        // Supported Groups
	/**/SignatureAlgorithms = 0x0D,    // Signature Algorithms
	PreSharedKey = 0x29,           // Pre-Shared Key
	/**/SupportedVersions = 0x2B,      // Supported TLS Versions
	Heartbeat = 0x15,              // Heartbeat
	SessionTicket = 0x23,          // Session Ticket
	RenegotiationInfo = 0xFF01,    // Renegotiation Info
	MaxFragmentLength = 0x13,      // Maximum Fragment Length
	EarlyData = 0x17,              // Early Data (0-RTT)
	Unknown = 0xFFFF               // Unknown extension type
};

enum class TLSSignatureScheme : uint16_t {
	RSA_PKCS1_SHA256 = 0x0401,
	RSA_PKCS1_SHA384 = 0x0501,
	RSA_PKCS1_SHA512 = 0x0601,
	ECDSA_SECP256R1_SHA256 = 0x0403,
	ECDSA_SECP384R1_SHA384 = 0x0503,
	ECDSA_SECP521R1_SHA512 = 0x0603,
	RSA_PSS_RSAE_SHA256 = 0x0804,
	RSA_PSS_RSAE_SHA384 = 0x0805,
	RSA_PSS_RSAE_SHA512 = 0x0806,
	ED25519 = 0x0807,
	ED448 = 0x0808
};

//enum class TLSCertificateType : uint8_t {
//	RSA_SIGN = 1,
//	ECDSA_SIGN = 3,
//	ED25519 = 7,
//	ED448 = 8
//};

enum class TLSNamedGroup : uint16_t {
	X25519 = 0x001D,
	X448 = 0x001E,
	secp256r1 = 0x0017,
	secp384r1 = 0x0018,
	secp521r1 = 0x0019
};

enum class TLSClientStateMachineState {
	WAITING_FOR_SERVER_HELLO,
	WAITING_FOR_ENCRYPTED_EXTENSIONS,
	WAITING_FOR_CERTIFICATE_OR_CERTIFICATE_REQUEST,
	WAITING_FOR_CERTIFICATE,
	WAITING_FOR_CERTIFICATE_VERIFY,
	WAITING_FOR_FINISHED,
	APPLICATION_DATA,
	CLOSED

};

enum class TLSServerStateMachineState {
	WAITING_FOR_CLIENT_HELLO,
	//WAITING_FOR_CERTIFICATE,
	//WAITING_FOR_CERTIFICATE_VERIFY,
	// implementation for only server authentication
	WAITING_FOR_FINISHED,

	APPLICATION_DATA,
	CLOSED
};

enum class TLSConnectionState {
	HANDSHAKING,
	APPLICATION_DATA,
	CLOSING,
	CLOSED
};

enum class TLSHandshakeProcessResult {
	CONTINUE,
	FAILURE,
	COMPLETE
};

