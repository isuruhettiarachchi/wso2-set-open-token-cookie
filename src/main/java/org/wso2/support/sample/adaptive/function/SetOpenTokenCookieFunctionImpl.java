package org.wso2.support.sample.adaptive.function;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.graalvm.polyglot.HostAccess;
import org.wso2.carbon.core.SameSiteCookie;
import org.wso2.carbon.core.ServletCookie;
import org.wso2.carbon.identity.application.authentication.framework.config.model.graph.js.JsServletResponse;
import org.wso2.carbon.identity.application.authentication.framework.util.FrameworkConstants;
import org.wso2.support.sample.adaptive.function.opentoken.OpenTokenEncoder;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.TimeZone;

/**
 * Adaptive authentication function implementation that generates an OpenToken
 * (per IETF draft-smith-opentoken-02) and sets it as an HTTP cookie on the
 * OAuth2 authorization response.
 *
 * <p>Usage from adaptive script:
 * <pre>
 * setOpenTokenCookie(context.response, "opentoken", {
 *     "password": "theSharedSecret",
 *     "cipherSuite": 2,
 *     "subject": "user@example.com",
 *     "tokenLifetimeSeconds": 300,
 *     "useDirectKey": false,
 *     "attributes": { "email": "user@example.com", "role": "admin" },
 *     "domain": ".example.com",
 *     "path": "/",
 *     "httpOnly": true,
 *     "secure": true,
 *     "sameSite": "None"
 * });
 * </pre>
 */
public class SetOpenTokenCookieFunctionImpl implements SetOpenTokenCookieFunction {

    private static final Log log = LogFactory.getLog(SetOpenTokenCookieFunctionImpl.class);

    private static final int DEFAULT_CIPHER_SUITE = 2;           // AES-128-CBC
    private static final int DEFAULT_LIFETIME_SECONDS = 300;
    private static final int COOKIE_SIZE_WARN_THRESHOLD = 4000;

    private static final String ISO8601_FORMAT = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    @HostAccess.Export
    @Override
    public void setOpenTokenCookie(final JsServletResponse response, final String name, final Object... params) {
        if (response == null) {
            log.warn("setOpenTokenCookie: response is null, skipping.");
            return;
        }
        if (name == null || name.isEmpty()) {
            log.warn("setOpenTokenCookie: cookie name is null or empty, skipping.");
            return;
        }

        Map<String, Object> options = extractOptions(params);
        if (options == null) {
            log.warn("setOpenTokenCookie: no options map provided, skipping.");
            return;
        }

        try {
            String tokenValue = buildToken(options);
            ServletCookie cookie = buildCookie(name, tokenValue, options);

            if (tokenValue.length() > COOKIE_SIZE_WARN_THRESHOLD) {
                log.warn("setOpenTokenCookie: encoded token length " + tokenValue.length()
                        + " exceeds " + COOKIE_SIZE_WARN_THRESHOLD
                        + " bytes; some browsers may reject it.");
            }

            response.getWrapped().getWrapped().addCookie(cookie);
            log.debug("setOpenTokenCookie: cookie '" + name + "' added to response.");

        } catch (Exception e) {
            log.warn("setOpenTokenCookie: failed to generate or set OpenToken cookie '" + name + "': "
                    + e.getMessage(), e);
        }
    }

    private String buildToken(Map<String, Object> options) throws Exception {
        String password = getRequiredString(options, "password");
        String subject = getRequiredString(options, "subject");
        int cipherSuite = getInt(options, "cipherSuite", DEFAULT_CIPHER_SUITE);
        int lifetimeSeconds = getInt(options, "tokenLifetimeSeconds", DEFAULT_LIFETIME_SECONDS);
        boolean useDirectKey = getBoolean(options, "useDirectKey", false);

        // Build payload: subject first, then timestamps, then custom attributes
        Map<String, String> payload = new LinkedHashMap<String, String>();
        payload.put("subject", subject);

        SimpleDateFormat sdf = new SimpleDateFormat(ISO8601_FORMAT);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));

        long nowMs = System.currentTimeMillis();
        Date notBefore = new Date(nowMs);
        Date notOnOrAfter = new Date(nowMs + (long) lifetimeSeconds * 1000L);
        // renew-until: same as not-on-or-after (single-use tokens; caller may extend if needed)
        Date renewUntil = notOnOrAfter;

        payload.put("not-before", sdf.format(notBefore));
        payload.put("not-on-or-after", sdf.format(notOnOrAfter));
        payload.put("renew-until", sdf.format(renewUntil));

        // Custom attributes
        Object attrsObj = options.get("attributes");
        if (attrsObj instanceof Map) {
            Map<?, ?> attrs = (Map<?, ?>) attrsObj;
            for (Map.Entry<?, ?> entry : attrs.entrySet()) {
                if (entry.getKey() != null && entry.getValue() != null) {
                    payload.put(entry.getKey().toString(), entry.getValue().toString());
                }
            }
        }

        OpenTokenEncoder encoder = new OpenTokenEncoder();
        return encoder.encode(password, cipherSuite, payload, useDirectKey);
    }

    private ServletCookie buildCookie(String name, String tokenValue, Map<String, Object> options) {
        ServletCookie cookie = new ServletCookie(name, tokenValue);

        Optional.ofNullable((String) options.get(FrameworkConstants.JSAttributes.JS_COOKIE_DOMAIN))
                .ifPresent(cookie::setDomain);
        Optional.ofNullable((String) options.get(FrameworkConstants.JSAttributes.JS_COOKIE_PATH))
                .ifPresent(cookie::setPath);
        Optional.ofNullable((String) options.get(FrameworkConstants.JSAttributes.JS_COOKIE_COMMENT))
                .ifPresent(cookie::setComment);
        Optional.ofNullable((Integer) options.get(FrameworkConstants.JSAttributes.JS_COOKIE_MAX_AGE))
                .ifPresent(cookie::setMaxAge);
        Optional.ofNullable((Integer) options.get(FrameworkConstants.JSAttributes.JS_COOKIE_VERSION))
                .ifPresent(cookie::setVersion);
        Optional.ofNullable((Boolean) options.get(FrameworkConstants.JSAttributes.JS_COOKIE_HTTP_ONLY))
                .ifPresent(cookie::setHttpOnly);
        Optional.ofNullable((Boolean) options.get(FrameworkConstants.JSAttributes.JS_COOKIE_SECURE))
                .ifPresent(cookie::setSecure);
        String sameSite = (String) options.get(FrameworkConstants.JSAttributes.JS_COOKIE_SAMESITE);
        Optional.ofNullable(sameSite != null ? SameSiteCookie.valueOf(sameSite) : null)
                .ifPresent(cookie::setSameSite);

        return cookie;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> extractOptions(Object[] params) {
        if (params == null || params.length == 0) {
            return null;
        }
        Object first = params[0];
        if (first instanceof Map) {
            return (Map<String, Object>) first;
        }
        return null;
    }

    private String getRequiredString(Map<String, Object> map, String key) {
        Object val = map.get(key);
        if (val == null) {
            throw new IllegalArgumentException("Missing required option: " + key);
        }
        return val.toString();
    }

    private int getInt(Map<String, Object> map, String key, int defaultValue) {
        Object val = map.get(key);
        if (val == null) {
            return defaultValue;
        }
        if (val instanceof Number) {
            return ((Number) val).intValue();
        }
        try {
            return Integer.parseInt(val.toString());
        } catch (NumberFormatException e) {
            log.warn("setOpenTokenCookie: non-integer value for '" + key + "': " + val + ", using default.");
            return defaultValue;
        }
    }

    private boolean getBoolean(Map<String, Object> map, String key, boolean defaultValue) {
        Object val = map.get(key);
        if (val == null) {
            return defaultValue;
        }
        if (val instanceof Boolean) {
            return (Boolean) val;
        }
        return Boolean.parseBoolean(val.toString());
    }
}
