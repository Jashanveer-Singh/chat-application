#include "pch.h"
#include <algorithm>
#include "handshakeNegotiationData.h"

void HandshakeNegotiationData::selectCipherSuite(const std::vector<TLSCipherSuite>& cipherSuites) {
	cipherSuite = cipherSuites[0];
	for (auto cp : cipherSuites) {
		cipherSuite = std::min(cp, cipherSuite);
	}
}

void HandshakeNegotiationData::selectNamedGroup(const std::vector<TLSNamedGroup>& namedGroups) {
	namedGroup = namedGroups[0];
	for (auto ng : namedGroups) {
		namedGroup = std::max(ng, namedGroup);
	}
}

void HandshakeNegotiationData::selectSignatureScheme(const std::vector<TLSSignatureScheme>& signatureSchemes) {
	signatureScheme = signatureSchemes[0];
	for (auto ss : signatureSchemes) {
		signatureScheme = std::min(ss, signatureScheme);
	}
}