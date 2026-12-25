package dev.webdefense.servlet;

import dev.webdefense.core.Decision;
import dev.webdefense.core.DefenseConfig;
import dev.webdefense.core.DefenseEngine;
import dev.webdefense.core.RequestContext;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;

/** Servlet entry point referenced by META-INF/web-fragment.xml. */
public final class DdosDefenseFilter implements Filter {
    private static final String CHECKED = DdosDefenseFilter.class.getName() + ".checked";
    private DefenseEngine engine;

    @Override
    public void init(FilterConfig ignored) throws ServletException {
        try {
            engine = new DefenseEngine(DefenseConfig.load());
        } catch (Exception ex) {
            throw new ServletException("Could not initialize web defense", ex);
        }
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (!(request instanceof HttpServletRequest http) || !(response instanceof HttpServletResponse out)
                || Boolean.TRUE.equals(request.getAttribute(CHECKED))) {
            chain.doFilter(request, response);
            return;
        }
        DefenseConfig config = engine.config();
        String ip = ClientIpResolver.resolve(http, engine, config.forwardedHeader());
        String path = http.getRequestURI();
        String context = http.getContextPath();
        if (context != null && !context.isEmpty() && path.startsWith(context + "/")) {
            path = path.substring(context.length());
        }
        Decision decision = engine.evaluate(new RequestContext(
                UUID.randomUUID().toString(), Instant.now(), ip, http.getMethod(),
                path, http.getHeader("User-Agent"), http.getContentLengthLong(), http.getRemoteAddr(), Map.of()));
        if (config.enabled() && config.addRateLimitHeaders() && decision.remaining() != Long.MAX_VALUE) {
            out.setHeader("X-RateLimit-Remaining", Long.toString(decision.remaining()));
        }
        if (decision.allowed()) {
            // Async dispatches represent the same logical HTTP request.
            request.setAttribute(CHECKED, Boolean.TRUE);
            chain.doFilter(request, response);
            return;
        }
        out.setStatus(decision.statusCode());
        out.setHeader("Retry-After", Long.toString(decision.retryAfterSeconds()));
        out.setContentType("text/plain");
        out.setCharacterEncoding("UTF-8");
        out.getWriter().write(config.responseMessage());
    }

    @Override
    public void destroy() {
        if (engine != null) engine.close();
    }
}
