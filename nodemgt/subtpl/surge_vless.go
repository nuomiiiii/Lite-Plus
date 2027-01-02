package subtpl

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
)

// surgeVLESSProducer wraps mmwX-plugins' Surge/SurgeMac producer to add native
// Surge 6+ (iOS 6.0+ / Mac 6.12+) VLESS support while delegating all other
// protocols unchanged.
type surgeVLESSProducer struct {
	inner substore.Producer
}

func (s *surgeVLESSProducer) GetType() string {
	return s.inner.GetType()
}

func (s *surgeVLESSProducer) Produce(proxies []substore.Proxy, outputType string, opts *substore.ProduceOptions) (interface{}, error) {
	if outputType == "internal" {
		return proxies, nil
	}
	if opts == nil {
		opts = &substore.ProduceOptions{}
	}

	type producedLine struct {
		line       string
		underlying string
		isVLESS    bool
	}
	inputNames := make(map[string]bool, len(proxies))
	outputNames := make(map[string]bool, len(proxies))
	for _, p := range proxies {
		inputNames[substore.GetString(p, "name")] = true
	}

	items := make([]producedLine, 0, len(proxies))
	for _, p := range proxies {
		origName := substore.GetString(p, "name")
		if strings.EqualFold(substore.GetString(p, "type"), "vless") {
			line, err := produceSurgeVLESS(p)
			if err != nil || line == "" {
				continue
			}
			underlying := strings.TrimSpace(substore.GetString(p, "underlying-proxy"))
			if underlying == "" {
				underlying = strings.TrimSpace(substore.GetString(p, "dialer-proxy"))
			}
			outputNames[origName] = true
			items = append(items, producedLine{line: line, underlying: underlying, isVLESS: true})
			continue
		}
		callOpts := opts
		if strings.EqualFold(substore.GetString(p, "type"), "hysteria2") &&
			strings.EqualFold(substore.GetString(p, "obfs"), "salamander") &&
			substore.IsPresent(p, "obfs-password") {
			obfsPass := substore.GetString(p, "obfs-password")
			if strings.TrimSpace(obfsPass) == "" || strings.ContainsAny(obfsPass, "\"\\\r\n") || strings.IndexFunc(obfsPass, isUnsafeSurgeRune) >= 0 {
				continue
			}
			copied := *opts
			copied.IncludeUnsupportedProxy = true
			callOpts = &copied
		}
		v, err := s.inner.Produce([]substore.Proxy{p}, outputType, callOpts)
		if err != nil {
			continue
		}
		str, ok := v.(string)
		if !ok {
			continue
		}
		str = strings.TrimSpace(strings.ReplaceAll(str, "\r\n", "\n"))
		if str == "" || strings.Contains(str, "\n") || strings.IndexFunc(str, isUnsafeSurgeRune) >= 0 {
			continue
		}
		outputNames[origName] = true
		items = append(items, producedLine{line: str})
	}

	if len(items) == 0 {
		return "", nil
	}
	var b strings.Builder
	for _, it := range items {
		line := it.line
		if it.isVLESS && it.underlying != "" {
			if !inputNames[it.underlying] || outputNames[it.underlying] {
				if safe := surgeSafeProxyRef(it.underlying); safe != "" {
					line += ",underlying-proxy=" + safe
				}
			}
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

func isUnsafeSurgeRune(r rune) bool {
	return unicode.IsControl(r) || r == '\u0085' || r == '\u2028' || r == '\u2029'
}

func surgeCleanName(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		if isUnsafeSurgeRune(r) || strings.ContainsRune(`,="'#;[]\`, r) {
			continue
		}
		b.WriteRune(r)
	}
	s := strings.TrimSpace(b.String())
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	return strings.TrimSpace(s)
}

func surgeSanitize(v, disallowed string, rejectSpace bool) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.Contains(v, "//") {
		return ""
	}
	for _, r := range v {
		if isUnsafeSurgeRune(r) || (rejectSpace && unicode.IsSpace(r)) || strings.ContainsRune(disallowed, r) {
			return ""
		}
	}
	return v
}

// surgeSafeProxyRef allows spaces in proxy group/node display names while
// rejecting all Surge INI syntax delimiters, quotes, comments, and newlines.
func surgeSafeProxyRef(v string) string { return surgeSanitize(v, `,"'=#;[]\`, false) }
func surgeSafeToken(v string) string    { return surgeSanitize(v, `,"'=#;\`, true) }
func surgeSafePath(v string) string     { return surgeSanitize(v, `,"'#;\`, true) }
func surgeSafeQuoted(v string) string   { return surgeSanitize(v, `,"'=\|#;`, false) }

func surgeVLESSFlow(raw string) string {
	f := strings.ToLower(strings.TrimSpace(raw))
	switch f {
	case "xtls-rprx-vision", "xtls-rprx-vision-udp443":
		return "xtls-rprx-vision"
	default:
		return ""
	}
}

func produceSurgeVLESS(p substore.Proxy) (string, error) {
	name := surgeCleanName(substore.GetString(p, "name"))
	server := surgeSafeToken(substore.GetString(p, "server"))
	port := substore.GetInt(p, "port")
	uuid := surgeSafeToken(substore.GetString(p, "uuid"))
	if name == "" || server == "" || port <= 0 || port > 65535 || uuid == "" {
		return "", fmt.Errorf("vless: invalid server, port, or uuid")
	}

	network := strings.ToLower(strings.TrimSpace(substore.GetString(p, "network")))
	if network == "raw" {
		network = "tcp"
	}
	switch network {
	case "", "tcp", "ws", "grpc":
	default:
		return "", fmt.Errorf("platform Surge does not support vless network %s", network)
	}

	if enc := strings.ToLower(strings.TrimSpace(substore.GetString(p, "encryption"))); enc != "" && enc != "none" {
		return "", fmt.Errorf("platform Surge does not support vless encryption %s", enc)
	}

	wsOpts := substore.GetMap(p, "ws-opts")
	if network == "ws" && wsOpts != nil && substore.GetBool(wsOpts, "v2ray-http-upgrade") {
		return "", fmt.Errorf("platform Surge does not support vless httpupgrade transport")
	}

	realityOpts := substore.GetMap(p, "reality-opts")
	isReality := realityOpts != nil
	var realityPubKey, realityShortID string
	if isReality {
		realityPubKey = surgeSafePath(substore.GetString(realityOpts, "public-key"))
		if realityPubKey == "" {
			return "", fmt.Errorf("vless reality requires public-key")
		}
		firstShortID, _, _ := strings.Cut(substore.GetString(realityOpts, "short-id"), ",")
		realityShortID = surgeSafeToken(firstShortID)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s=vless,%s,%d,username=%s", name, server, port, uuid)

	// Vision flow requires plain TCP transport in Surge (cannot be combined with WS or gRPC).
	if network == "" || network == "tcp" {
		if flow := surgeVLESSFlow(substore.GetString(p, "flow")); flow != "" {
			b.WriteString(",flow=")
			b.WriteString(flow)
		}
	}

	// Transport options
	switch network {
	case "ws":
		b.WriteString(",ws=true")
		if wsOpts != nil {
			if path := surgeSafePath(substore.GetString(wsOpts, "path")); path != "" {
				b.WriteString(",ws-path=")
				b.WriteString(path)
			}
			if headers := substore.GetMap(wsOpts, "headers"); len(headers) > 0 {
				keys := make([]string, 0, len(headers))
				for k := range headers {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				parts := make([]string, 0, len(keys))
				for _, k := range keys {
					sk := surgeSafeToken(k)
					sv := surgeSafeQuoted(fmt.Sprint(headers[k]))
					if sk == "" || sv == "" || strings.Contains(sk, ":") || strings.Contains(sk, "|") {
						continue
					}
					parts = append(parts, fmt.Sprintf(`%s:"%s"`, sk, sv))
				}
				if len(parts) > 0 {
					b.WriteString(",ws-headers=")
					b.WriteString(strings.Join(parts, "|"))
				}
			}
		}
	case "grpc":
		b.WriteString(",grpc=true")
		if grpcOpts := substore.GetMap(p, "grpc-opts"); grpcOpts != nil {
			if svc := surgeSafeToken(substore.GetString(grpcOpts, "grpc-service-name")); svc != "" {
				b.WriteString(",grpc-service-name=")
				b.WriteString(svc)
			}
		}
	}

	// Security options: REALITY implies TLS 1.3 in Surge; omit tls=true and skip-cert-verify.
	sni := surgeSafeToken(substore.GetSNI(p))
	fp := surgeSafeToken(substore.GetString(p, "client-fingerprint"))
	if isReality {
		if sni != "" {
			b.WriteString(",sni=")
			b.WriteString(sni)
		}
		b.WriteString(",reality-public-key=")
		b.WriteString(realityPubKey)
		if realityShortID != "" {
			b.WriteString(",reality-short-id=")
			b.WriteString(realityShortID)
		}
		if fp != "" {
			b.WriteString(",client-fingerprint=")
			b.WriteString(fp)
		}
	} else if substore.GetBool(p, "tls") {
		b.WriteString(",tls=true")
		if sni != "" {
			b.WriteString(",sni=")
			b.WriteString(sni)
		}
		if alpn := substore.GetStringSlice(p, "alpn"); len(alpn) > 0 {
			cleanALPN := make([]string, 0, len(alpn))
			for _, item := range alpn {
				if tok := surgeSafeToken(item); tok != "" {
					cleanALPN = append(cleanALPN, tok)
				}
			}
			if len(cleanALPN) > 0 {
				fmt.Fprintf(&b, `,alpn="%s"`, strings.Join(cleanALPN, ","))
			}
		}
		if substore.IsPresent(p, "skip-cert-verify") {
			fmt.Fprintf(&b, ",skip-cert-verify=%v", substore.GetBool(p, "skip-cert-verify"))
		}
		if fp != "" {
			b.WriteString(",client-fingerprint=")
			b.WriteString(fp)
		}
	}

	// Optional common Surge options (underlying-proxy is unified and emitted in Produce).
	if substore.IsPresent(p, "tfo") {
		fmt.Fprintf(&b, ",tfo=%v", substore.GetBool(p, "tfo"))
	}

	return b.String(), nil
}
