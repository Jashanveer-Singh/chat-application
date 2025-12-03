#pragma once
#include <string>
#include <vector>

#include "enums.h"

class Extension {
public:
	virtual TLSExtensionType getType() const = 0;
	virtual void appendBytes(std::vector<uint8_t>&) const = 0;
	virtual void fromBytes(const std::vector<uint8_t>& data) = 0;
	virtual ~Extension() = default;
};

class SNIExtension : public Extension {
public:
	std::string serverName;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;

};

class ALPNExtension : public Extension {
public:
	std::vector<std::string> protocols;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;

};

class SupportedVersionsClientExtension : public Extension {
public:
	std::vector<TLSVersion> versions;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};
class SupportedVersionServerExtension : public Extension {
public:
	TLSVersion selectedVersion;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

class CookieExtension : public Extension {
public:
	std::vector<uint8_t> cookieData;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

class SignatureAlgorithmsExtension : public Extension {
public:
	std::vector<TLSSignatureScheme> signatureSchemes;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

class CertificateAuthoritiesExtension : public Extension {
public:
	std::vector<std::string> authorities;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

class OIDFiltersExtension : public Extension {
public:
	std::vector<std::string> oids;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

class PostHandshakeAuthExtension : public Extension {
public:
	// Post-handshake authentication data would go here
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

class SupportedGroupsExtension : public Extension {
public:
	std::vector<TLSNamedGroup> namedGroups;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

class KeyShareEntry : public Extension {
public:
	TLSNamedGroup group;
	std::vector<uint8_t> keyExchangeData;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

class KeyShareClientExtension : public Extension {
public:
	std::vector<KeyShareEntry> keyShares;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

class KeyShareServerExtension : public Extension {
public:
	KeyShareEntry keyShare;
	TLSExtensionType getType() const override;
	void appendBytes(std::vector<uint8_t>&) const override;
	void fromBytes(const std::vector<uint8_t>& data) override;
};

inline Extension* ExtensionFactory(TLSExtensionType type, bool isClient) {
	switch (type) {
	case TLSExtensionType::SNI:
		return new SNIExtension;
	case TLSExtensionType::ALPN:
		return new ALPNExtension;
	case TLSExtensionType::KeyShare:
		if (isClient) return new KeyShareClientExtension;
		return new KeyShareServerExtension;
	case TLSExtensionType::SupportedGroups:
		return new SupportedGroupsExtension;
	case TLSExtensionType::SignatureAlgorithms:
		return new SignatureAlgorithmsExtension;
	case TLSExtensionType::PreSharedKey:
		return nullptr; // To be implemented
	case TLSExtensionType::SupportedVersions:
		if (isClient) return new SupportedVersionsClientExtension;
		return new SupportedVersionServerExtension;
	case TLSExtensionType::Heartbeat:
		return nullptr; // To be implemented
	case TLSExtensionType::SessionTicket:
		return nullptr; // To be implemented
	case TLSExtensionType::RenegotiationInfo:
		return nullptr; // To be implemented
	}
}
