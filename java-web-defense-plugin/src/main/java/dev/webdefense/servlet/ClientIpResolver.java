package dev.webdefense.servlet;

import dev.webdefense.core.DefenseEngine;
import dev.webdefense.core.IpLiteral;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Enumeration;
import java.util.function.Predicate;

public final class ClientIpResolver {
    private ClientIpResolver() {}

    public static String resolve(HttpServletRequest request, DefenseEngine engine, String forwardedHeader) {
        String remote = request.getRemoteAddr();
        Enumeration<String> headers = request.getHeaders(forwardedHeader);
        StringBuilder combined = new StringBuilder();
        if (headers != null) {
            while (headers.hasMoreElements()) {
                String value = headers.nextElement();
                if (value == null || combined.length() + value.length() + 1 > 8192)
                    return resolve(remote, null, engine::isTrustedProxy);
                if (!combined.isEmpty()) combined.append(',');
                combined.append(value);
            }
        }
        return resolve(remote, combined.toString(), engine::isTrustedProxy);
    }

    static String resolve(String rawRemote, String forwarded, Predicate<String> trustedProxy) {
        String remote = IpLiteral.canonical(rawRemote);
        if (remote == null) return "unknown";
        if (!trustedProxy.test(remote) || forwarded == null || forwarded.isBlank()
                || forwarded.length() > 8192) return remote;
        // Each trusted forwarding hop appends the address it observed.
        // Start at the actual peer and stop at the first untrusted address.
        String current = remote;
        String[] chain = forwarded.split(",", -1);
        for (int i = chain.length - 1; i >= 0; i--) {
            if (!trustedProxy.test(current)) break;
            String next = IpLiteral.canonical(chain[i].trim());
            if (next == null) return remote;
            current = next;
        }
        return current;
    }
}
