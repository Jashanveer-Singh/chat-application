#pragma once

#include <vector>
#include <memory>

#include "handshake.h"
#include "enums.h"

constexpr size_t TLSRecordHeaderSize = 5;
constexpr size_t TLSMaxRecordPayloadSize = 16384;

struct TLSHeader {
	TLSContentType type;
	TLSVersion legacyVersion;
	uint16_t length;

	void appendBytes(std::vector<uint8_t>& buffer) const;
	void fromBytes(const std::vector<uint8_t>& buffer);
};

// Alert fragment
class AlertFragment {
private:
	TLSAlertLevel level;
	TLSAlertDescription description;
	
public:
	AlertFragment();
	AlertFragment(TLSAlertLevel lvl, TLSAlertDescription desc);
	
	TLSAlertLevel getLevel() const;
	void setLevel(TLSAlertLevel lvl);
	
	TLSAlertDescription getDescription() const;
	void setDescription(TLSAlertDescription desc);
	
	void appendBytes(std::vector<uint8_t>& buffer) const;
	void fromBytes(const std::vector<uint8_t>& buffer);
};

// Change Cipher Spec fragment
class ChangeCipherSpecFragment {
public:
	ChangeCipherSpecFragment();
	void appendBytes(std::vector<uint8_t>& buffer) const;
	void fromBytes(const std::vector<uint8_t>& buffer);
};

// Application Data fragment
class ApplicationDataFragment {
private:
	std::vector<uint8_t> data;
	
public:
	ApplicationDataFragment();
	explicit ApplicationDataFragment(const std::vector<uint8_t>& d);
	
	const std::vector<uint8_t>& getData() const;
	void setData(const std::vector<uint8_t>& d);
	
	void appendBytes(std::vector<uint8_t>& buffer) const;
	void fromBytes(const std::vector<uint8_t>& buffer);
};