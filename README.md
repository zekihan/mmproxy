# mmproxy

A Linux PROXY protocol relay that forwards TCP streams and UDP datagrams to fixed or explicitly enabled dynamic destinations. The TCP frontend uses epoll and borrows splice pipes only while a direction has work. UDP flows and TCP sessions use the same admission and descriptor budget.

```sh
mmproxy -p tcp -l 127.0.0.1:2222 -4 127.0.0.1:2223 -6 '[::1]:2223' \
  -allowed-subnets /etc/mmproxy/allowed-subnets.txt -v 1
```

TCP and UDP listeners require an explicit peer trust configuration. For a local proxy on IPv4 loopback, put `127.0.0.1/32` in `/etc/mmproxy/allowed-subnets.txt`. Use one trusted peer CIDR per line. Blank lines and `#` comments are allowed. A supplied file must contain at least one CIDR.

If an existing standalone listener omitted the allowlist, configure `-allowed-subnets` with the trusted proxy CIDRs. To intentionally accept PROXY headers from any peer that can reach the listener, omit the file and set `-allow-unrestricted-peers` explicitly.

```sh
mmproxy -p tcp -l 127.0.0.1:2222 -4 127.0.0.1:2223 -allow-unrestricted-peers
```

A supplied allowlist takes precedence when both flags are set. PROXY headers are required by default. For TCP, `-allow-raw-tcp` requires a nonempty peer allowlist and enables transparent forwarding of raw peer addresses. `-raw-detection-timeout` defaults to 200 ms, and incomplete PROXY prefixes use the regular header deadline.

`-dynamic-destination` allows trusted peers to supply a destination. Use `-allowed-destinations` to restrict dynamic destination CIDRs. If supplied, the flag must name a file containing at least one CIDR. Valid addressless headers select the fixed backend by frontend family and use an ordinary backend connection. UDP accepts PROXY v2 datagrams and `-close-after` configures flow idle expiry.

Run with `CAP_NET_ADMIN` for transparent forwarding and built-in routing. Set `MMPROXY_SETUP_ROUTING=true` to install loopback routes and rules in the process network namespace. The default table is 123 and default rule priority is 32765. Override them with `MMPROXY_ROUTING_TABLE` and `MMPROXY_ROUTING_PRIORITY`. Existing matching entries stay in place. Conflicting entries stop startup. The process leaves policy routing installed on exit.

The scratch image runs as UID 65532. Grant `NET_ADMIN` and drop the other capabilities. The runtime must permit the executable to gain this capability at exec time. Make the mounted allowlist readable by UID 65532.

```sh
docker run --rm --cap-drop=ALL --cap-add=NET_ADMIN \
  --mount type=bind,src=/etc/mmproxy/allowed-subnets.txt,dst=/allowed-subnets.txt,readonly \
  -e MMPROXY_SETUP_ROUTING=true ghcr.io/zekihan/mmproxy:1.0.3 \
  -l 127.0.0.1:2222 -allowed-subnets /allowed-subnets.txt
```

The relay and parser are first-party. The policy routing encoder and environment contract derive from the first-party dockerfiles mmproxy entrypoint. The upstream v2.3.1 binary is only built inside compatibility tests.

Run `go test -race ./...` and `go vet ./...` locally. The CI namespace tests install routing in an isolated network namespace. Release binaries target Linux amd64 and arm64.

| Namespace test | Behavior |
| --- | --- |
| TCP forwarding | Both implementations preserve the source and half-close streams. mmproxy also selects the IPv6 backend from a TCP6 PROXY header over an IPv4 listener and accepts fragmented headers. |
| Dynamic destinations | Both forward PROXY v1 TCP and PROXY v2 UDP to the advertised destination when enabled. The namespace fixtures use transparent listeners and multiple listener sockets. |
| UDP flow expiry | Both expire idle flows using `-close-after`. mmproxy keeps existing flows when its connection budget blocks new ones and admits new flows after expiry. |
| Mixed TCP | mmproxy requires an explicit nonempty peer allowlist. It preserves the frontend source for both silent and talk-first raw TCP. Addressless headers use an ordinary connection to the fixed backend. |
| Policy routing | mmproxy reuses matching entries and rejects conflicts. |
