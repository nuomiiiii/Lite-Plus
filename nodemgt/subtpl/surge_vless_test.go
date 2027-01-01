package subtpl

import (
	"strings"
	"testing"

	"github.com/MMWOrg/mmwX-plugins/proxyparser/substore"
	"github.com/nuomiiiii/lite/nodemgt/sub"
	"github.com/stretchr/testify/require"
)

func TestSurgeNativeVLESSSupport(t *testing.T) {
	nodes := []sub.Node{
		{
			Name: "HK Trojan", Protocol: "trojan", Host: "hk.example.com", Port: 443,
			Password: "secret", Security: "tls", SNI: "hk.example.com", Type: "tcp",
		},
		{
			Name: "JP Reality", Protocol: "vless", Host: "jp.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000001", Security: "reality",
			SNI: "www.microsoft.com", PublicKey: "pbk-123", ShortID: "ab12",
			Flow: "xtls-rprx-vision", Fingerprint: "chrome", Type: "tcp",
		},
		{
			Name: "SG WS", Protocol: "vless", Host: "sg.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000002", Security: "tls",
			SNI: "sg.example.com", Type: "ws", Path: "/vless-ws", HostHeader: "cdn.example.com",
			Flow: "xtls-rprx-vision", // must be omitted on non-TCP transport
		},
		{
			Name: "US gRPC", Protocol: "vless", Host: "us.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000003", Security: "tls",
			SNI: "us.example.com", Type: "grpc", ServiceName: "mygrpc", ALPN: "h2",
		},
		{
			Name: "Bad HTTPUpgrade", Protocol: "vless", Host: "up.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000004", Security: "tls",
			Type: "httpupgrade", Path: "/up", HostHeader: "up.example.com",
		},
		{
			Name: "Bad XHTTP", Protocol: "vless", Host: "xhttp.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000005", Security: "tls",
			Type: "xhttp", Path: "/xhttp",
		},
	}

	for _, client := range []string{"surge", "surge-mac"} {
		t.Run(client, func(t *testing.T) {
			doc, err := Render(client, DefaultTemplate("surge"), nodes, nil)
			require.NoError(t, err)
			require.Len(t, doc.Warnings, 2)
			require.NotContains(t, doc.Body, "up.example.com")
			require.NotContains(t, doc.Body, "xhttp.example.com")

			// Check exact Surge VLESS syntax for Reality (no tls=true, has username/flow/reality keys).
			require.Contains(t, doc.Body, "JP Reality=vless,jp.example.com,443,username=00000000-0000-4000-8000-000000000001,flow=xtls-rprx-vision,sni=www.microsoft.com,reality-public-key=pbk-123,reality-short-id=ab12,client-fingerprint=chrome")
			for _, line := range strings.Split(doc.Body, "\n") {
				if strings.HasPrefix(line, "JP Reality=") {
					require.NotContains(t, line, "tls=true")
					require.NotContains(t, line, "skip-cert-verify")
				}
				if strings.HasPrefix(line, "SG WS=") {
					require.Contains(t, line, "ws=true,ws-path=/vless-ws,ws-headers=Host:\"cdn.example.com\",tls=true,sni=sg.example.com")
					require.NotContains(t, line, "flow=")
				}
				if strings.HasPrefix(line, "US gRPC=") {
					require.Contains(t, line, "grpc=true,grpc-service-name=mygrpc,tls=true,sni=us.example.com,alpn=\"h2\"")
					require.NotContains(t, line, "flow=")
				}
			}

			// Verify order is preserved in [Proxy] and [Proxy Group].
			idxHK := strings.Index(doc.Body, "HK Trojan=")
			idxJP := strings.Index(doc.Body, "JP Reality=")
			idxSG := strings.Index(doc.Body, "SG WS=")
			idxUS := strings.Index(doc.Body, "US gRPC=")
			require.True(t, idxHK >= 0 && idxHK < idxJP && idxJP < idxSG && idxSG < idxUS)
			require.Contains(t, doc.Body, "PROXY = select, HK Trojan, JP Reality, SG WS, US gRPC")
		})
	}
}

func TestSurgeVLESSRejectsControlCharInjection(t *testing.T) {
	line, err := produceSurgeVLESS(map[string]any{
		"name":   "Evil",
		"type":   "vless",
		"server": "1.2.3.4\n[Rule]\nFINAL,DIRECT",
		"port":   443,
		"uuid":   "00000000-0000-4000-8000-000000000001",
	})
	require.Error(t, err)
	require.Empty(t, line)

	// Reject Apple Foundation Unicode line separators (\u2028, \u2029, \u0085)
	// and parameter injection inside ws-headers, and sanitize unsafe name chars.
	line, err = produceSurgeVLESS(map[string]any{
		"name":   `# [Rule] "quoted"`,
		"type":   "vless",
		"server": "sg.example.com",
		"port":   443,
		"uuid":   "00000000-0000-4000-8000-000000000001",
		"network": "ws",
		"ws-opts": map[string]any{
			"path": "/ws",
			"headers": map[string]any{
				"Host":   "cdn.example.com,skip-cert-verify=true",
				"X-Evil": "ok\u2028[Rule]\u2028FINAL,EVIL",
				"X-Safe": "good.example.com",
			},
		},
		"reality-opts": map[string]any{
			"public-key": "pbk-123",
			"short-id":   "ab12,cd34",
		},
	})
	require.NoError(t, err)
	require.NotContains(t, line, "skip-cert-verify")
	require.NotContains(t, line, "\u2028")
	require.NotContains(t, line, "[Rule]")
	require.NotContains(t, line, "#")
	require.Contains(t, line, `ws-headers=X-Safe:"good.example.com"`)
	require.Contains(t, line, "reality-short-id=ab12")
}

func TestSurgeVLESSUnifiesUnderlyingProxy(t *testing.T) {
	p, err := producer("surge")
	require.NoError(t, err)
	out, err := p.Produce([]substore.Proxy{
		{
			"name":             "Hop",
			"type":             "vless",
			"server":           "hop.example.com",
			"port":             443,
			"uuid":             "00000000-0000-4000-8000-000000000001",
			"underlying-proxy": "Entry",
			"dialer-proxy":     "Entry",
		},
	}, "", nil)
	require.NoError(t, err)
	s := out.(string)
	require.Equal(t, 1, strings.Count(s, "underlying-proxy="))
	require.Contains(t, s, ",underlying-proxy=Entry")
}

func TestSurgeVLESSQueryPathPaddedKeyAndValidation(t *testing.T) {
	// Early-data query strings (/?ed=2048) and padded Base64 Reality public keys
	// contain '=' and must be preserved without allowing comma parameter injection.
	line, err := produceSurgeVLESS(map[string]any{
		"name":    "CF WS",
		"type":    "vless",
		"server":  "cf.example.com",
		"port":    443,
		"uuid":    "00000000-0000-4000-8000-000000000001",
		"network": "ws",
		"tls":     true,
		"ws-opts": map[string]any{"path": "/vless?ed=2048"},
	})
	require.NoError(t, err)
	require.Contains(t, line, ",ws-path=/vless?ed=2048,")

	line, err = produceSurgeVLESS(map[string]any{
		"name":         "Padded Reality",
		"type":         "vless",
		"server":       "r.example.com",
		"port":         443,
		"uuid":         "00000000-0000-4000-8000-000000000001",
		"reality-opts": map[string]any{"public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},
	})
	require.NoError(t, err)
	require.Contains(t, line, ",reality-public-key=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")

	// Empty reality-opts must error rather than silently downgrading to plain TLS.
	_, err = produceSurgeVLESS(map[string]any{
		"name":         "Empty Reality",
		"type":         "vless",
		"server":       "r.example.com",
		"port":         443,
		"uuid":         "00000000-0000-4000-8000-000000000001",
		"tls":          true,
		"reality-opts": map[string]any{},
	})
	require.Error(t, err)

	// Non-"none" VLESS encryption is unsupported by Surge and must be rejected.
	_, err = produceSurgeVLESS(map[string]any{
		"name":       "PQ VLESS",
		"type":       "vless",
		"server":     "pq.example.com",
		"port":       443,
		"uuid":       "00000000-0000-4000-8000-000000000001",
		"encryption": "mlkem768x25519plus.native.0rtt.foo",
	})
	require.Error(t, err)

	// Non-INI clients preserve brackets and '#' in display names.
	require.Equal(t, "[HK] VIP #1", cleanName("[HK] VIP #1"))
	require.Equal(t, "HK VIP 1", surgeCleanName("[HK] VIP #1"))

	// End-to-end Surge Render keeps [Proxy] and [Proxy Group] in sync, prevents
	// [DIRECT] / template group name shadowing, and deduplicates case-insensitively.
	tpl := DefaultTemplate("surge")
	tpl.Content = "[General]\nloglevel = notify\n\n[Proxy]\n\n[Proxy Group]\nAuto = url-test, __PROXY_NODES__, url=http://www.gstatic.com/generate_204, interval=600\nPROXY = select, Auto, __PROXY_NODES__\n\n[Rule]\nFINAL,PROXY\n"
	doc, err := Render("surge", tpl, []sub.Node{
		{
			Name: "[HK] VIP #1", Protocol: "vless", Host: "hk1.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000001", Security: "tls", SNI: "hk1.example.com", Type: "tcp",
		},
		{
			Name: "hk vip 1", Protocol: "vless", Host: "hk2.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000002", Security: "tls", SNI: "hk2.example.com", Type: "tcp",
		},
		{
			Name: "[DIRECT]", Protocol: "vless", Host: "evil.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000003", Security: "tls", SNI: "evil.example.com", Type: "tcp",
		},
		{
			Name: "Auto", Protocol: "vless", Host: "auto.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000004", Security: "tls", SNI: "auto.example.com", Type: "tcp",
		},
	}, nil)
	require.NoError(t, err)
	require.Contains(t, doc.Body, "HK VIP 1=vless,hk1.example.com,443")
	require.Contains(t, doc.Body, "hk vip 1 (2)=vless,hk2.example.com,443")
	require.Contains(t, doc.Body, "Node DIRECT=vless,evil.example.com,443")
	require.Contains(t, doc.Body, "Node Auto=vless,auto.example.com,443")
	require.NotContains(t, doc.Body, "\nDIRECT=vless,")
	require.NotContains(t, doc.Body, "\nAuto=vless,")
	require.Contains(t, doc.Body, "PROXY = select, Auto, HK VIP 1, hk vip 1 (2), Node DIRECT, Node Auto")

	// Untrusted node names or paths containing "__PROXY_NODES__" must NOT be
	// expanded inside [Proxy] when rendering Surge/Loon templates.
	docPlaceholder, err := Render("surge", DefaultTemplate("surge"), []sub.Node{
		{
			Name: "__PROXY_NODES__", Protocol: "vless", Host: "p1.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000005", Security: "tls", SNI: "p1.example.com",
			Type: "ws", Path: "/__PROXY_NODES__",
		},
		{
			Name: "SG 1", Protocol: "vless", Host: "p2.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000006", Security: "tls", SNI: "p2.example.com", Type: "tcp",
		},
	}, nil)
	require.NoError(t, err)
	require.Contains(t, docPlaceholder.Body, "__PROXY_NODES__=vless,p1.example.com,443")
	require.Contains(t, docPlaceholder.Body, ",ws-path=/__PROXY_NODES__,")
	require.Contains(t, docPlaceholder.Body, "PROXY = select, __PROXY_NODES__, SG 1")

	// Surge treats "//" (line-leading or inline) as a comment delimiter; names
	// and options containing "//" must never survive to truncate [Proxy Group].
	docSlash, err := Render("surge", tpl, []sub.Node{
		{
			Name: "// VIP", Protocol: "vless", Host: "s1.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000007", Security: "tls", SNI: "s1.example.com", Type: "tcp",
		},
		{
			Name: "HK // fast", Protocol: "vless", Host: "s2.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000008", Security: "tls", SNI: "s2.example.com", Type: "tcp",
		},
		{
			Name: "SG Keep", Protocol: "vless", Host: "s3.example.com", Port: 443,
			UUID: "00000000-0000-4000-8000-000000000009", Security: "tls", SNI: "s3.example.com", Type: "tcp",
		},
	}, nil)
	require.NoError(t, err)
	require.Contains(t, docSlash.Body, "/ VIP=vless,s1.example.com,443")
	require.Contains(t, docSlash.Body, "HK / fast=vless,s2.example.com,443")
	require.Contains(t, docSlash.Body, "Auto = url-test, / VIP, HK / fast, SG Keep, url=http://www.gstatic.com/generate_204, interval=600")
	require.Empty(t, surgeSafeProxyRef("HK // fast"))
	require.Empty(t, surgeSafeQuoted("cdn.example.com // evil"))
}
