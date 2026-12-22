package utils

import "strings"

// thirdParties are services that many sites embed: analytics, ads, consent
// banners, chat, logins, and public copies of libraries. A host is listed as
// precisely as needed, because some companies serve their own site from a
// sibling (static.licdn.com, www.bing.com).
var thirdParties = func() map[string]bool {
	m := make(map[string]bool)
	for _, host := range strings.Fields(`
		googletagmanager.com google-analytics.com googleadservices.com
		googlesyndication.com doubleclick.net googleoptimize.com
		accounts.google.com apis.google.com maps.googleapis.com
		connect.facebook.net bat.bing.com clarity.ms snap.licdn.com
		static.ads-twitter.com analytics.tiktok.com sc-static.net
		adobedtm.com demdex.net omtrdc.net everestjs.net adsrvr.org
		criteo.com criteo.net taboola.com outbrain.com amazon-adsystem.com
		adnxs.com rubiconproject.com pubmatic.com quantserve.com
		scorecardresearch.com chartbeat.com parsely.com
		cookielaw.org onetrust.com cookiebot.com trustarc.com
		usercentrics.eu cookieyes.com
		go-mpulse.net newrelic.com nr-data.net sentry-cdn.com
		datadoghq-browser-agent.com cloudflareinsights.com bugsnag.com
		hotjar.com fullstory.com segment.com segment.io mxpnl.com
		mixpanel.com amplitude.com heapanalytics.com optimizely.com
		medallia.com evgnet.com onelink-edge.com qualtrics.com
		launchdarkly.com branch.io appsflyer.com appsflyersdk.com
		hs-scripts.com hs-analytics.net hs-banner.com marketo.net pardot.com
		intercom.io intercomcdn.com zdassets.com drift.com crisp.chat
		tawk.to livechatinc.com
		js.stripe.com hcaptcha.com recaptcha.net challenges.cloudflare.com
		appleid.cdn-apple.com
		cdnjs.cloudflare.com cdn.jsdelivr.net unpkg.com ajax.googleapis.com
		code.jquery.com use.typekit.net use.fontawesome.com
		kit.fontawesome.com js.api.here.com api.mapbox.com`) {
		m[host] = true
	}
	return m
}()

// IsThirdParty reports whether host belongs to a well-known service that sites
// embed, so that its scripts say nothing about the site.
func IsThirdParty(host string) bool {
	host = strings.ToLower(host)
	for host != "" {
		if thirdParties[host] {
			return true
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return false
}
