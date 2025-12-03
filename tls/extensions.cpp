#include "pch.h"
#include "extensions.h"
#include "util.h"

TLSExtensionType SNIExtension::getType() const {
	return TLSExtensionType::SNI;
}

void SNIExtension::appendBytes(std::vector<uint8_t>& buffer) const {
	std::vector<uint8_t> nameList;
	TLSUtil::appendUInt16(nameList, 0);
	TLSUtil::appendUInt8(nameList, 0);
	TLSUtil::appendUInt16(nameList, serverName.size());
	for (char c : serverName) {
		TLSUtil::appendUInt8(nameList, c);
	}
	TLSUtil::appendUInt16(buffer, nameList.size());
	TLSUtil::appendVector(buffer, nameList);
}

void SNIExtension::fromBytes(const std::vector<uint8_t>& data) {
}

TLSExtensionType ALPNExtension::getType() const {
	return TLSExtensionType::ALPN;
}

void ALPNExtension::appendBytes(std::vector<uint8_t>& buffer) const {
	std::vector<uint8_t> protocolList;
	for (const auto& proto : protocols) {
		TLSUtil::appendUInt8(protocolList, proto.size());
		for (char c : proto) {
			TLSUtil::appendUInt8(protocolList, c);
		}
	}
	TLSUtil::appendUInt16(buffer, protocolList.size());
	TLSUtil::appendVector(buffer, protocolList);
}

void ALPNExtension::fromBytes(const std::vector<uint8_t>& data) {
}

TLSExtensionType SupportedVersionsClientExtension::getType() const {
	return TLSExtensionType::SupportedVersions;
}

void SupportedVersionsClientExtension::appendBytes(std::vector<uint8_t>& buffer) const {
	std::vector<uint8_t> versionList;
	for (auto ver : versions) {
		TLSUtil::appendUInt16(versionList, static_cast<uint16_t>(ver));
	}
	TLSUtil::appendUInt8(buffer, versionList.size());
	TLSUtil::appendVector(buffer, versionList);
}

void SupportedVersionsClientExtension::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset{ 0 };
	size_t size = TLSUtil::readUInt8(data, offset);
	for (size_t i = 0; i < size / 2; i++) {
		versions.push_back(static_cast<TLSVersion>(TLSUtil::readUInt16(data, offset)));
	}
}

TLSExtensionType SupportedVersionServerExtension::getType() const {
	return TLSExtensionType::SupportedVersions;
}

void SupportedVersionServerExtension::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(selectedVersion));
}

void SupportedVersionServerExtension::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset{ 0 };
	selectedVersion = static_cast<TLSVersion>(TLSUtil::readUInt16(data, offset));
}

TLSExtensionType CookieExtension::getType() const {
	return TLSExtensionType::Unknown;
}

void CookieExtension::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt16(buffer, cookieData.size());
	TLSUtil::appendVector(buffer, cookieData);
}

void CookieExtension::fromBytes(const std::vector<uint8_t>& data) {
}

TLSExtensionType SignatureAlgorithmsExtension::getType() const {
	return TLSExtensionType::SignatureAlgorithms;
}

void SignatureAlgorithmsExtension::appendBytes(std::vector<uint8_t>& buffer) const {
	std::vector<uint8_t> schemes;
	for (auto scheme : signatureSchemes) {
		TLSUtil::appendUInt16(schemes, static_cast<uint16_t>(scheme));
	}
	TLSUtil::appendUInt16(buffer, schemes.size());
	TLSUtil::appendVector(buffer, schemes);
}

void SignatureAlgorithmsExtension::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset{ 0 };
	size_t size = TLSUtil::readUInt16(data, offset);
	for (size_t i = 0; i < size / 2; i++) {
		signatureSchemes.push_back(static_cast<TLSSignatureScheme>(TLSUtil::readUInt16(data, offset)));
	}
}

TLSExtensionType CertificateAuthoritiesExtension::getType() const {
	return TLSExtensionType::Unknown;
}

void CertificateAuthoritiesExtension::appendBytes(std::vector<uint8_t>& buffer) const {
}

void CertificateAuthoritiesExtension::fromBytes(const std::vector<uint8_t>& data) {
}

TLSExtensionType OIDFiltersExtension::getType() const {
	return TLSExtensionType::Unknown;
}

void OIDFiltersExtension::appendBytes(std::vector<uint8_t>& buffer) const {
}

void OIDFiltersExtension::fromBytes(const std::vector<uint8_t>& data) {
}

TLSExtensionType PostHandshakeAuthExtension::getType() const {
	return TLSExtensionType::Unknown;
}

void PostHandshakeAuthExtension::appendBytes(std::vector<uint8_t>& buffer) const {
}

void PostHandshakeAuthExtension::fromBytes(const std::vector<uint8_t>& data) {
}

TLSExtensionType SupportedGroupsExtension::getType() const {
	return TLSExtensionType::SupportedGroups;
}

void SupportedGroupsExtension::appendBytes(std::vector<uint8_t>& buffer) const {
	std::vector<uint8_t> groups;
	for (auto group : namedGroups) {
		TLSUtil::appendUInt16(groups, static_cast<uint16_t>(group));
	}
	TLSUtil::appendUInt16(buffer, groups.size());
	TLSUtil::appendVector(buffer, groups);
}

void SupportedGroupsExtension::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset{ 0 };
	size_t size = TLSUtil::readUInt16(data, offset);
	for (size_t i = 0; i < size / 2; i++) {
		namedGroups.push_back(static_cast<TLSNamedGroup>(TLSUtil::readUInt16(data, offset)));
	}
}

TLSExtensionType KeyShareEntry::getType() const {
	return TLSExtensionType::KeyShare;
}

void KeyShareEntry::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(group));
	TLSUtil::appendUInt16(buffer, keyExchangeData.size());
	TLSUtil::appendVector(buffer, keyExchangeData);
}

void KeyShareEntry::fromBytes(const std::vector<uint8_t>& data) {
	size_t offset{ 0 };
	group = static_cast<TLSNamedGroup>(TLSUtil::readUInt16(data, offset));
	size_t size = (TLSUtil::readUInt16(data, offset));
	keyExchangeData.reserve(size);
	for (size_t i = 0; i < size; i++)
		keyExchangeData.push_back(TLSUtil::readUInt8(data, offset));
}

TLSExtensionType KeyShareClientExtension::getType() const {
	return TLSExtensionType::KeyShare;
}

void KeyShareClientExtension::appendBytes(std::vector<uint8_t>& buffer) const {
	std::vector<uint8_t> shares;
	for (const auto& share : keyShares) {
		auto tempBuf = std::vector<uint8_t>();
		share.appendBytes(tempBuf);
		TLSUtil::appendVector(shares, tempBuf);
	}
	TLSUtil::appendUInt16(buffer, keyShares.size());
	TLSUtil::appendVector(buffer, shares);
}

void KeyShareClientExtension::fromBytes(const std::vector<uint8_t>& data) {
	//constexpr keyShareEntryLen = 
	size_t offset{ 0 };
	size_t size = TLSUtil::readUInt16(data, offset);
	keyShares.resize(size);
	for (auto& keyShare: keyShares) {
		std::vector<uint8_t> keyShareData{ data.begin() + offset, data.end()};
		keyShare.fromBytes(keyShareData);
		offset += (4 + keyShare.keyExchangeData.size());
	}
}

TLSExtensionType KeyShareServerExtension::getType() const {
	return TLSExtensionType::KeyShare;
}

void KeyShareServerExtension::appendBytes(std::vector<uint8_t>& buffer) const {
	keyShare.appendBytes(buffer);
}

void KeyShareServerExtension::fromBytes(const std::vector<uint8_t>& data) {
	keyShare.fromBytes(data);
}