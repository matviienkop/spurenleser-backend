package pl.pasha.spurenleser.backend;

import com.mongodb.MongoException;
import java.time.Instant;
import java.net.SocketTimeoutException;
import java.io.EOFException;
import java.util.Locale;
import java.util.Objects;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;
import org.springframework.web.context.request.async.AsyncRequestNotUsableException;

@RestControllerAdvice
public class ApiAdvice {
    private static final Logger LOG = LoggerFactory.getLogger(ApiAdvice.class);

    @ExceptionHandler(ApiException.class)
    public ResponseEntity<Object> api(ApiException exception) {
        ResponseEntity.BodyBuilder response = ResponseEntity.status(exception.status());
        if (exception.status() == 429) {
            response.header("Retry-After", Long.toString(300 - Instant.now().getEpochSecond() % 300));
        }
        return response.body(Map.of("error", exception.code()));
    }

    @ExceptionHandler(MongoException.class)
    public ResponseEntity<Object> database(MongoException exception) {
        LOG.error("Database operation failed: {}", exception.getClass().getSimpleName());
        return Api.response(503, Map.of("error", "temporarily_unavailable"));
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<Object> missing() {
        return Api.response(404, Map.of("error", "not_found"));
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Object> method() {
        return Api.response(405, Map.of("error", "method_not_allowed"));
    }

    @ExceptionHandler(AsyncRequestNotUsableException.class)
    public void disconnected(AsyncRequestNotUsableException exception) {
        Throwable cause = exception;
        for (int depth = 0; depth < 32 && Objects.nonNull(cause.getCause()) && cause.getCause() != cause; depth++) {
            cause = cause.getCause();
        }
        // The response is already unusable; writing an error body would fail again.
        LOG.warn("Response connection lost: {} ({})", cause.getClass().getSimpleName(), disconnectReason(cause));
    }

    static String disconnectReason(Throwable cause) {
        if (cause instanceof SocketTimeoutException) {
            return "socket_timeout";
        }
        if (cause instanceof EOFException) {
            return "unexpected_eof";
        }
        String message = Objects.toString(cause.getMessage(), "").toLowerCase(Locale.ROOT);
        if (message.contains("broken pipe")) {
            return "broken_pipe";
        }
        if (message.contains("connection reset")) {
            return "connection_reset";
        }
        if (message.contains("connection aborted")) {
            return "connection_aborted";
        }
        return "unusable_response";
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Object> unexpected(Exception exception) {
        LOG.error("Request failed: {}", exception.getClass().getSimpleName());
        return Api.response(503, Map.of("error", "temporarily_unavailable"));
    }
}
