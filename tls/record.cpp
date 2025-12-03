#include "pch.h"
#include "record.h"
#include "util.h"

void TLSHeader::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt8(buffer, static_cast<uint8_t>(type));
	TLSUtil::appendUInt16(buffer, static_cast<uint16_t>(legacyVersion));
	TLSUtil::appendUInt16(buffer, length);
}

void TLSHeader::fromBytes(const std::vector<uint8_t>& buffer) {
	size_t offset = 0;
	type = static_cast<TLSContentType>(TLSUtil::readUInt8(buffer, offset));
	legacyVersion = static_cast<TLSVersion>(TLSUtil::readUInt16(buffer, offset));
	length = TLSUtil::readUInt16(buffer, offset);
}

AlertFragment::AlertFragment() = default;
AlertFragment::AlertFragment(TLSAlertLevel lvl, TLSAlertDescription desc) : level(lvl), description(desc) {}

TLSAlertLevel AlertFragment::getLevel() const { return level; }
void AlertFragment::setLevel(TLSAlertLevel lvl) { level = lvl; }

TLSAlertDescription AlertFragment::getDescription() const { return description; }
void AlertFragment::setDescription(TLSAlertDescription desc) { description = desc; }


void AlertFragment::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt8(buffer, static_cast<uint8_t>(level));
	TLSUtil::appendUInt8(buffer, static_cast<uint8_t>(description));
}

void AlertFragment::fromBytes(const std::vector<uint8_t>& buffer) {
	if (buffer.size() < 2) return;
	size_t offset = 0;
	level = static_cast<TLSAlertLevel>(TLSUtil::readUInt8(buffer, offset));
	description = static_cast<TLSAlertDescription>(TLSUtil::readUInt8(buffer, offset));
}


ChangeCipherSpecFragment::ChangeCipherSpecFragment() = default;

void ChangeCipherSpecFragment::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendUInt8(buffer, 1);
}

void ChangeCipherSpecFragment::fromBytes(const std::vector<uint8_t>& buffer) {
}


ApplicationDataFragment::ApplicationDataFragment() = default;
ApplicationDataFragment::ApplicationDataFragment(const std::vector<uint8_t>& d) : data(d) {}

const std::vector<uint8_t>& ApplicationDataFragment::getData() const { return data; }
void ApplicationDataFragment::setData(const std::vector<uint8_t>& d) { data = d; }

void ApplicationDataFragment::appendBytes(std::vector<uint8_t>& buffer) const {
	TLSUtil::appendVector(buffer, data);
}

void ApplicationDataFragment::fromBytes(const std::vector<uint8_t>& buffer) {
	data = buffer;
}
