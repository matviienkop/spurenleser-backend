package pl.pasha.spurenleser.backend;

import java.util.Map;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class TrackerApplication {
    public static void main(String[] args) {
        if (args.length > 0 && args[0].equals("provision")) {
            ProvisionCommand.run(args);
            return;
        }
        SpringApplication app = new SpringApplication(TrackerApplication.class);
        String address = System.getenv().getOrDefault("HTTP_ADDR", "127.0.0.1:18088");
        int separator = address.lastIndexOf(':');
        if (separator <= 0) {
            throw new IllegalArgumentException("HTTP_ADDR must contain host:port");
        }
        app.setDefaultProperties(Map.of("server.address", address.substring(0, separator),
                "server.port", address.substring(separator + 1)));
        app.run(args);
    }
}
