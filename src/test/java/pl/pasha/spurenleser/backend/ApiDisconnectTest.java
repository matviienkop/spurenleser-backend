package pl.pasha.spurenleser.backend;

import jakarta.servlet.http.HttpServletResponse;
import java.io.EOFException;
import java.io.IOException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.async.AsyncRequestNotUsableException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ApiDisconnectTest {
    @RestController
    static class DisconnectedDownload {
        @GetMapping("/disconnected-image")
        public byte[] download(HttpServletResponse response) throws IOException {
            response.setContentType("application/octet-stream");
            response.flushBuffer();
            throw new AsyncRequestNotUsableException("write failed", new SocketException("Broken pipe"));
        }
    }

    @Test
    void committedBinaryResponseDoesNotReceiveSecondaryJsonError() throws Exception {
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new DisconnectedDownload())
                .setControllerAdvice(new ApiAdvice()).build();
        mvc.perform(get("/disconnected-image")).andExpect(status().isOk())
                .andExpect(content().bytes(new byte[0]));
    }

    @Test
    void classifiesTransportFailuresWithoutExposingRawMessages() {
        assertEquals("socket_timeout", ApiAdvice.disconnectReason(new SocketTimeoutException("sensitive address")));
        assertEquals("broken_pipe", ApiAdvice.disconnectReason(new SocketException("Broken pipe /private/path")));
        assertEquals("connection_reset", ApiAdvice.disconnectReason(new SocketException("Connection reset by peer")));
        assertEquals("connection_aborted", ApiAdvice.disconnectReason(new SocketException("Connection aborted")));
        assertEquals("unexpected_eof", ApiAdvice.disconnectReason(new EOFException("private URL")));
        assertEquals("unusable_response", ApiAdvice.disconnectReason(new IOException("secret=/private/path")));
    }
}
