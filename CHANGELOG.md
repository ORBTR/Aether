# Changelog

## [0.6.0](https://github.com/ORBTR/Aether/compare/v0.5.0...v0.6.0) (2026-12-18)


### ⚠ BREAKING CHANGES

* aether requires quic-go v0.59.1, gobwas/ws v1.5.0 and pion/dtls v3.1.14, the releases with the fixes for their known vulnerabilities, and NewQuicSession takes the *quic.Conn quic-go now returns

### Bug Fixes

* aether requires quic-go v0.59.1, gobwas/ws v1.5.0 and pion/dtls v3.1.14, the releases with the fixes for their known vulnerabilities, and NewQuicSession takes the *quic.Conn quic-go now returns ([9b2bc59](https://github.com/ORBTR/Aether/commit/9b2bc59fe952b7a26d8caecff99fbdda6689b326))

## [0.5.0](https://github.com/ORBTR/Aether/compare/v0.4.0...v0.5.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* ParseProtocol no longer reads "vl1" or "noise-udp" as ProtoNoise, "websocket" as ProtoWebSocket or "tls" as ProtoTCP, and the ProtocolVL1, ProtocolQUIC, ProtocolWS, ProtocolGRPC and ProtocolTCP second names are gone; NewTransport refuses the same spellings.

### Features

* ProtoTLS names the TLS bootstrap, and ParseProtocol reads only the names String writes ([2cf5c95](https://github.com/ORBTR/Aether/commit/2cf5c9578df143a77f5bd05fcdbf6ef2303f5acc))

## [0.4.0](https://github.com/ORBTR/Aether/compare/v0.3.0...v0.4.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* NATType and its constants, ReflexiveAddress.NATType and NATBehaviour.LegacyType are removed; read ReflexiveAddress.NAT and NATBehaviour's Mapping and Filtering.

### Bug Fixes

* aether requires golang.org/x/net v0.64.0, whose idna package checks each DNS label's length before converting a hostname, so a long invalid hostname no longer costs unbounded CPU ([ba4d473](https://github.com/ORBTR/Aether/commit/ba4d47316e990888d09529837aebecd232f79fce))


### Code Refactoring

* NAT is classified by the RFC 5780 mapping and filtering pair alone, and NATType, its constants and LegacyType go ([1814a19](https://github.com/ORBTR/Aether/commit/1814a19ad9d4d86a29d6970e718230c04028632e))

## [0.3.0](https://github.com/ORBTR/Aether/compare/v0.2.0...v0.3.0) (2026-12-08)


### ⚠ BREAKING CHANGES

* STUNClient no longer has DetectNATType, and nat.STUNClient and NoiseTransport lose their DetectNATType methods; DetectNATBehaviour is the classification. RendezvousPayload's NATType field is replaced by NAT and RendezvousPayloadSize is 28.

### Bug Fixes

* a RENDEZVOUS frame carries the RFC 5780 mapping and filtering pair, and the relay fallback chooses its strategy from that pair ([cf162d9](https://github.com/ORBTR/Aether/commit/cf162d9700c56304b05b1edd22434adc9f939fbc))

## [0.2.0](https://github.com/ORBTR/Aether/compare/v0.1.0...v0.2.0) (2026-12-03)


### ⚠ BREAKING CHANGES

* DefaultsForClass, TransportClassForProtocol and adapter.MaxAppMessageBudget each also return an error.
* health.Monitor.AvgRTT, a second name for SRTT, is removed

### Bug Fixes

* an unknown transport class or protocol is refused instead of given ClassSTREAM's frame ([e718d7c](https://github.com/ORBTR/Aether/commit/e718d7c61ceb4f23f5e79eabbc69332c7036cde5))


### Code Refactoring

* health.Monitor.AvgRTT, a second name for SRTT, is removed ([4b439e2](https://github.com/ORBTR/Aether/commit/4b439e222c7bbc7d67536e61364785464e8a19d6))

## [0.1.0](https://github.com/ORBTR/Aether/compare/v0.0.118...v0.1.0) (2026-12-02)


### ⚠ BREAKING CHANGES

* the package github.com/ORBTR/aether/discovery no longer exists; github.com/bbmumford/reach/discovery provides DNSSRVDiscoverer, BrowserDNSDiscoverer, MDNSDiscoverer and MultiDiscoverer.
* rpc/client (Client, NewClient, RPCResponse) is removed.

### Features

* the rpc/client package is removed ([8705ea8](https://github.com/ORBTR/Aether/commit/8705ea8a9e9ac8fb21d7d55393e215d7190d20c4))


### Bug Fixes

* a TCP session's write batch carries at most the transport class's frame size, so a Ping never waits behind a whole queue ([34651f5](https://github.com/ORBTR/Aether/commit/34651f50be480aac2590e9f0b89cff0a52022d56))
* aether requires golang.org/x/net v0.60.0, google.golang.org/grpc v1.83.2 and github.com/pion/stun/v3, so no dependency version on its call paths carries a known vulnerability (pion/stun v0.6.1 brought pion/dtls/v2, which has no fixed release) ([99b1a7c](https://github.com/ORBTR/Aether/commit/99b1a7cf2f3c7ae5c49eb1587cd52d0a24d04783))
* dropped errors are handled or discarded where the code says why, and the tests check every error ([d08c3b3](https://github.com/ORBTR/Aether/commit/d08c3b3071b749bda4155bd68c6070e60b1a84c8))
* the js/wasm build finds closeAbandoned, which lives beside noiseConn in a file every build carries ([0fc5ae2](https://github.com/ORBTR/Aether/commit/0fc5ae20d2afc3fb16c5c8ff1a96491eef6e317e))


### Code Refactoring

* the discovery package is removed, since peer discovery lives in reach's discovery package ([3c34f0f](https://github.com/ORBTR/Aether/commit/3c34f0fe137a0420a0bbb21e1ec06f6b2de30f9d))
