package xyz.arrowstorm.vetlnk.core.util;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** HTTP plumbing shared by the network checks. */
public final class HttpSupport {

    public static final String USER_AGENT =
            "vetlnk-java/0.1 (+https://github.com/Arrowstorm-Technologies-LLC/vetlnk-mcp)";
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(10);

    private HttpSupport() {
    }

    /** A response whose body was read only up to a fixed cap (possibly zero bytes). */
    public record CappedResponse(int statusCode, HttpHeaders headers, byte[] body, URI uri) {

        /** Header value the way httpx returns it: case-insensitive, repeated values joined by ", ". */
        public String header(String name) {
            List<String> values = headers.allValues(name);
            return values.isEmpty() ? null : String.join(", ", values);
        }

        public String bodyText() {
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    /** Raised when an exchange fails at the transport level (connect, TLS, timeout). */
    public static final class TransportException extends IOException {
        private static final long serialVersionUID = 1L;

        public TransportException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** Builds a client. {@code followRedirects} maps to {@link HttpClient.Redirect#ALWAYS}, like httpx. */
    public static HttpClient newClient(boolean followRedirects, Duration connectTimeout) {
        return HttpClient.newBuilder()
                .followRedirects(followRedirects ? HttpClient.Redirect.ALWAYS : HttpClient.Redirect.NEVER)
                .connectTimeout(connectTimeout)
                .version(HttpClient.Version.HTTP_1_1)
                .build();
    }

    /**
     * Sends a request and reads at most {@code maxBodyBytes} of the body before cancelling the
     * stream. The cap is enforced here, client-side, so a server that ignores a Range header (or
     * just keeps sending) cannot force a full download. {@code maxBodyBytes == 0} never reads the
     * body at all.
     */
    public static CappedResponse sendCapped(HttpClient client, HttpRequest request, int maxBodyBytes, Duration timeout)
            throws IOException {
        CompletableFuture<HttpResponse<byte[]>> future =
                client.sendAsync(request, info -> new CappedSubscriber(maxBodyBytes));
        try {
            HttpResponse<byte[]> response = future.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            return new CappedResponse(response.statusCode(), response.headers(), response.body(), response.uri());
        } catch (TimeoutException e) {
            future.cancel(true);
            throw new TransportException("timed out after " + timeout.toMillis() + " ms", e);
        } catch (InterruptedException e) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw new TransportException("interrupted", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            String message = cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage();
            throw new TransportException(message, cause);
        }
    }

    /** Lower-cased header map with repeated values joined by ", ", like {@code dict(httpx.Headers)}. */
    public static Map<String, String> flattenHeaders(HttpHeaders headers) {
        Map<String, String> out = new LinkedHashMap<>();
        headers.map().forEach((name, values) -> {
            if (!name.startsWith(":")) {
                out.merge(name.toLowerCase(Locale.ROOT), String.join(", ", values), (a, b) -> a + ", " + b);
            }
        });
        return out;
    }

    /**
     * Converts a URL string to a {@link URI}, percent-encoding characters that {@code URI} rejects
     * but HTTP clients such as httpx quietly encode (spaces, non-ASCII, stray brackets in paths).
     */
    public static URI toUri(String url) {
        try {
            return new URI(url);
        } catch (URISyntaxException e) {
            StringBuilder out = new StringBuilder();
            for (byte b : url.getBytes(StandardCharsets.UTF_8)) {
                int c = b & 0xFF;
                if (c > 0x20 && c < 0x7F && "\"<>\\^`{|}".indexOf(c) < 0) {
                    out.append((char) c);
                } else {
                    out.append('%').append(String.format(Locale.ROOT, "%02X", c));
                }
            }
            try {
                return new URI(out.toString());
            } catch (URISyntaxException again) {
                throw new IllegalArgumentException("Invalid URL: " + url, again);
            }
        }
    }

    private static final class CappedSubscriber implements HttpResponse.BodySubscriber<byte[]> {
        private final int cap;
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        private Flow.Subscription subscription;

        CappedSubscriber(int cap) {
            this.cap = cap;
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            if (cap <= 0) {
                subscription.cancel();
                result.complete(new byte[0]);
            } else {
                subscription.request(1);
            }
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer item : items) {
                int take = Math.min(item.remaining(), cap - buffer.size());
                byte[] chunk = new byte[take];
                item.get(chunk);
                buffer.write(chunk, 0, take);
                if (buffer.size() >= cap) {
                    subscription.cancel();
                    result.complete(buffer.toByteArray());
                    return;
                }
            }
            subscription.request(1);
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            result.complete(buffer.toByteArray());
        }
    }
}
